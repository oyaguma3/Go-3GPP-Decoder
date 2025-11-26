package main

import (
	"bytes"
	"embed"
	"encoding/hex"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/exec"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/joho/godotenv"
)

//go:embed assets
var assetsFS embed.FS

// Config holds server configuration
type Config struct {
	ServerAddr    string
	ServerPort    string
	TsharkPath    string
	Text2pcapPath string
}

var config Config

func init() {
	// Load .env file if it exists
	_ = godotenv.Load()

	config.ServerAddr = getEnv("SERVER_ADDR", "127.0.0.1")
	config.ServerPort = getEnv("SERVER_PORT", "8080")
	config.TsharkPath = getEnv("TSHARK_PATH", "")
	config.Text2pcapPath = getEnv("TEXT2PCAP_PATH", "")
}

func getEnv(key, fallback string) string {
	if value, exists := os.LookupEnv(key); exists {
		return value
	}
	return fallback
}

func main() {
	r := gin.Default()

	// Serve static files from embedded filesystem
	assetsRoot, err := fs.Sub(assetsFS, "assets")
	if err != nil {
		log.Fatal(err)
	}
	r.StaticFS("/assets", http.FS(assetsRoot))

	// Serve index.html at root
	r.GET("/", func(c *gin.Context) {
		content, err := assetsFS.ReadFile("assets/index.html")
		if err != nil {
			c.String(http.StatusNotFound, "Not Found")
			return
		}
		c.Data(http.StatusOK, "text/html; charset=utf-8", content)
	})

	// API: Decode
	r.POST("/api/decode", decodeHandler)

	addr := fmt.Sprintf("%s:%s", config.ServerAddr, config.ServerPort)
	log.Printf("Server starting at http://%s", addr)
	if err := r.Run(addr); err != nil {
		log.Fatal(err)
	}
}

type DecodeRequest struct {
	Hex      string `json:"hex"`
	Protocol string `json:"protocol"`
}

func decodeHandler(c *gin.Context) {
	var req DecodeRequest
	// Support both JSON and Form data
	if c.ContentType() == "application/json" {
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid JSON"})
			return
		}
	} else {
		req.Hex = c.PostForm("hex")
		req.Protocol = c.PostForm("protocol")
	}

	// Clean up hex string (remove spaces, newlines, 0x prefix)
	cleanHex := strings.Map(func(r rune) rune {
		if strings.ContainsRune("0123456789abcdefABCDEF", r) {
			return r
		}
		return -1
	}, req.Hex)

	if len(cleanHex) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Empty input"})
		return
	}

	// Run text2pcap -> tshark pipeline
	output, err := runPipeline(cleanHex, req.Protocol)
	if err != nil {
		log.Printf("Pipeline error: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": fmt.Sprintf("Decoding failed: %v", err), "details": string(output)})
		return
	}

	c.Data(http.StatusOK, "text/plain; charset=utf-8", output)
}

func runPipeline(hexString string, protocol string) ([]byte, error) {
	tsharkBin := config.TsharkPath
	if tsharkBin == "" {
		tsharkBin = "tshark"
	}

	// 1. Prepare text2pcap input (Offset + Bytes)
	// 000000 48 65 6c 6c 6f ...
	var text2pcapInput strings.Builder
	data, err := hex.DecodeString(hexString)
	if err != nil {
		return nil, fmt.Errorf("invalid hex: %v", err)
	}

	for i, b := range data {
		if i%16 == 0 {
			if i > 0 {
				text2pcapInput.WriteString("\n")
			}
			text2pcapInput.WriteString(fmt.Sprintf("%06x ", i))
		}
		text2pcapInput.WriteString(fmt.Sprintf("%02x ", b))
	}

	// 2. Setup text2pcap command
	// Use DLT 147 (User 0) to allow arbitrary protocol decoding via UAT
	text2pcapBin := config.Text2pcapPath
	if text2pcapBin == "" {
		text2pcapBin = "text2pcap"
	}
	// -l 147: User 0
	text2pcapCmd := exec.Command(text2pcapBin, "-l", "147", "-", "-")
	text2pcapCmd.Stdin = strings.NewReader(text2pcapInput.String())

	var pcapOut bytes.Buffer
	text2pcapCmd.Stdout = &pcapOut
	var text2pcapErr bytes.Buffer
	text2pcapCmd.Stderr = &text2pcapErr

	if err := text2pcapCmd.Run(); err != nil {
		return nil, fmt.Errorf("text2pcap failed: %v, stderr: %s", err, text2pcapErr.String())
	}

	// 3. Setup tshark command
	// tshark -r - -o "uat:user_dlts:..." -V
	args := []string{"-r", "-", "-V"}
	if protocol != "" {
		// Configure User 0 (DLT 147) to be decoded as the specified protocol
		// Format: "User 0 (DLT=147)","<protocol>","0","","0",""
		// We use 0 for header/trailer sizes.
		uat := fmt.Sprintf("\"User 0 (DLT=147)\",\"%s\",\"0\",\"\",\"0\",\"\"", protocol)
		args = append(args, "-o", fmt.Sprintf("uat:user_dlts:%s", uat))
	}

	tsharkCmd := exec.Command(tsharkBin, args...)
	tsharkCmd.Stdin = &pcapOut
	var tsharkOut bytes.Buffer
	var tsharkErr bytes.Buffer
	tsharkCmd.Stdout = &tsharkOut
	tsharkCmd.Stderr = &tsharkErr

	if err := tsharkCmd.Run(); err != nil {
		return tsharkErr.Bytes(), fmt.Errorf("tshark failed: %v, stderr: %s", err, tsharkErr.String())
	}

	return filterOutput(tsharkOut.String()), nil
}

func filterOutput(output string) []byte {
	lines := strings.Split(output, "\n")
	var filteredLines []string
	skipMode := true

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}

		// Logic to skip "Frame" and "User 0" blocks
		// We assume the interesting protocol starts after these.
		// "Frame 1: ..."
		// "User 0 (DLT=147), ..."
		//     DLT: 147
		//     Payload: ...

		if skipMode {
			if strings.HasPrefix(line, "Frame ") {
				continue
			}
			if strings.HasPrefix(line, "User 0 (DLT=147)") {
				continue
			}
			// If it's indented and we are in skipMode (implied by being after Frame/User0 start),
			// it's likely details of Frame or User0.
			// However, we need to be careful not to skip the *content* if it's just text.
			// But standard tshark -V output has top-level protocols at no indentation (or minimal).
			// Actually, tshark -V output is usually:
			// Protocol 1
			//     Field A
			// Protocol 2
			//     Field B

			// If line starts with space/tab, it belongs to the previous top-level item.
			// If we skipped the previous top-level item (Frame/User0), we skip its children.
			if strings.HasPrefix(line, "    ") || strings.HasPrefix(line, "\t") {
				continue
			}

			// Found a line that is NOT Frame or User0 and NOT indented -> Start of interesting content
			skipMode = false
		}

		filteredLines = append(filteredLines, line)
	}

	return []byte(strings.Join(filteredLines, "\n"))
}
