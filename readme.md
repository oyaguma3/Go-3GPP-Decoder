# Go-3GPP-Decoder (Web Version)

A web-based tool to decode 3GPP packets (or any hex dump) using Wireshark's `tshark` backend.

<img width="837" height="847" alt="decode_sample" src="https://github.com/user-attachments/assets/19cddf39-7e47-412d-96fd-fb4d1892ef10" />

## Prerequisites

- **Go 1.23+**
- **Wireshark (tshark)** installed and available in PATH.
- **Frontend Libraries**: You must download the following files and place them in `assets/js/`:
    - `htmx.min.js` (from [htmx.org](https://htmx.org/))
    - `alpine.min.js` (from [alpinejs.dev](https://alpinejs.dev/))

## Setup

1.  **Clone/Download** this repository.
2.  **Install Dependencies**:
    ```bash
    go mod tidy
    ```
3.  **Configure**:
    - Copy `.env` (optional) to customize port or tshark path.
    - Default: `http://127.0.0.1:8080`

## Usage

1.  **Run the server**:
    ```bash
    go run main.go
    ```
    Or build and run:
    ```bash
    go build -o decoder.exe
    ./decoder.exe
    ```
2.  **Open Browser**:
    - Navigate to `http://127.0.0.1:8080`.
3.  **Decode**:
    - Paste a Hex Dump (e.g., `450000...`) into the top text area.
    - Click **Decode**.
    - View the parsed tree in the bottom area.

## Troubleshooting

- **"Tshark execution failed"**: Ensure `tshark` is in your PATH or set `TSHARK_PATH` in `.env`.
- **"Failed to parse JSON"**: The input might not be a valid packet or `tshark` failed to output valid JSON. Check the server logs.
- **Empty Output**: If the hex dump is just a payload (e.g. NAS) without headers, `tshark` might not decode it fully unless it recognizes the context. This tool wraps data in a generic Ethernet frame.

## License

MIT

