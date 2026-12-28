package mcpshim

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"sync/atomic"
)

type mcpRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type mcpResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *mcpError       `json:"error,omitempty"`
}

type mcpError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// RunShim speaks the MCP JSON-RPC 2.0 stdio protocol on in/out, forwarding
// tools/list and tools/call to the plugin Broker identified by VANDRA_MCP_*.
func RunShim(in io.Reader, out io.Writer, getenv func(string) string) error {
	if getenv == nil {
		getenv = os.Getenv
	}
	socket := getenv(EnvSocket)
	session := getenv(EnvSession)
	token := getenv(EnvToken)

	var callSeq atomic.Int64
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 64<<10), 16<<20)

	write := func(resp mcpResponse) error {
		resp.JSONRPC = "2.0"
		b, err := json.Marshal(resp)
		if err != nil {
			return err
		}
		_, err = out.Write(append(b, '\n'))
		return err
	}

	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var req mcpRequest
		if err := json.Unmarshal(line, &req); err != nil {
			continue
		}
		// Notifications have no id and expect no reply.
		if len(req.ID) == 0 || string(req.ID) == "null" {
			continue
		}
		switch req.Method {
		case "initialize":
			var initParams struct {
				ProtocolVersion string `json:"protocolVersion"`
			}
			_ = json.Unmarshal(req.Params, &initParams)
			version := initParams.ProtocolVersion
			if version == "" {
				version = "2024-11-05"
			}
			if err := write(mcpResponse{
				ID: req.ID,
				Result: map[string]any{
					"protocolVersion": version,
					"capabilities": map[string]any{
						"tools": map[string]any{"listChanged": false},
					},
					"serverInfo": map[string]any{
						"name":    "vandra-bridge",
						"version": "0.1.0",
					},
				},
			}); err != nil {
				return err
			}
		case "ping":
			if err := write(mcpResponse{ID: req.ID, Result: map[string]any{}}); err != nil {
				return err
			}
		case "tools/list":
			if socket == "" || session == "" || token == "" {
				if err := write(mcpResponse{ID: req.ID, Result: map[string]any{"tools": []any{}}}); err != nil {
					return err
				}
				continue
			}
			resp, err := queryBroker(socket, brokerRequest{
				Action:  "list",
				Session: session,
				Token:   token,
			})
			if err != nil {
				if werr := write(mcpResponse{ID: req.ID, Error: &mcpError{Code: -32000, Message: err.Error()}}); werr != nil {
					return werr
				}
				continue
			}
			mcpTools := make([]map[string]any, 0, len(resp.Tools))
			for _, t := range resp.Tools {
				entry := map[string]any{
					"name":        t.Name,
					"inputSchema": parseToolSchema(t.Schema),
				}
				if t.Description != "" {
					entry["description"] = t.Description
				}
				mcpTools = append(mcpTools, entry)
			}
			if err := write(mcpResponse{ID: req.ID, Result: map[string]any{"tools": mcpTools}}); err != nil {
				return err
			}
		case "tools/call":
			var p struct {
				Name      string          `json:"name"`
				Arguments json.RawMessage `json:"arguments"`
			}
			if err := json.Unmarshal(req.Params, &p); err != nil || p.Name == "" {
				if werr := write(mcpResponse{ID: req.ID, Error: &mcpError{Code: -32602, Message: "invalid tools/call params"}}); werr != nil {
					return werr
				}
				continue
			}
			if socket == "" || session == "" || token == "" {
				if werr := write(mcpResponse{
					ID: req.ID,
					Result: map[string]any{
						"content": []map[string]any{{"type": "text", "text": "vandra bridge is not active in this session"}},
						"isError": true,
					},
				}); werr != nil {
					return werr
				}
				continue
			}
			callID := fmt.Sprintf("mcp-%d", callSeq.Add(1))
			resp, err := queryBroker(socket, brokerRequest{
				Action:  "call",
				Session: session,
				Token:   token,
				CallID:  callID,
				Tool:    p.Name,
				Args:    p.Arguments,
			})
			if err != nil {
				if werr := write(mcpResponse{
					ID: req.ID,
					Result: map[string]any{
						"content": []map[string]any{{"type": "text", "text": err.Error()}},
						"isError": true,
					},
				}); werr != nil {
					return werr
				}
				continue
			}
			if resp.Error != "" {
				if werr := write(mcpResponse{
					ID: req.ID,
					Result: map[string]any{
						"content": []map[string]any{{"type": "text", "text": resp.Error}},
						"isError": true,
					},
				}); werr != nil {
					return werr
				}
				continue
			}
			if err := write(mcpResponse{
				ID: req.ID,
				Result: map[string]any{
					"content": []map[string]any{{"type": "text", "text": resp.Text}},
				},
			}); err != nil {
				return err
			}
		default:
			if err := write(mcpResponse{ID: req.ID, Error: &mcpError{Code: -32601, Message: "method not found"}}); err != nil {
				return err
			}
		}
	}
	return scanner.Err()
}

func queryBroker(socket string, req brokerRequest) (brokerResponse, error) {
	conn, err := net.Dial("unix", socket)
	if err != nil {
		return brokerResponse{}, err
	}
	defer func() { _ = conn.Close() }()
	b, err := json.Marshal(req)
	if err != nil {
		return brokerResponse{}, err
	}
	if _, err := conn.Write(append(b, '\n')); err != nil {
		return brokerResponse{}, err
	}
	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 64<<10), 16<<20)
	if !scanner.Scan() {
		if err := scanner.Err(); err != nil {
			return brokerResponse{}, err
		}
		return brokerResponse{}, io.EOF
	}
	var resp brokerResponse
	if err := json.Unmarshal(scanner.Bytes(), &resp); err != nil {
		return brokerResponse{}, err
	}
	return resp, nil
}

// parseToolSchema accepts either a JSON-encoded string (Vandra's PluginTool.schema
// protobuf string field) or a direct JSON schema object.
func parseToolSchema(raw json.RawMessage) any {
	fallback := map[string]any{"type": "object"}
	if len(raw) == 0 {
		return fallback
	}
	var asStr string
	if json.Unmarshal(raw, &asStr) == nil {
		if asStr == "" {
			return fallback
		}
		var obj map[string]any
		if json.Unmarshal([]byte(asStr), &obj) == nil && obj != nil {
			return obj
		}
		return fallback
	}
	var obj map[string]any
	if json.Unmarshal(raw, &obj) == nil && obj != nil {
		return obj
	}
	return fallback
}
