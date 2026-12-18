package mcp

import (
	"context"
	"fmt"
	"net/http"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

// ConnectInMemory connects an MCP client session directly to srv using the SDK's
// symmetrical in-memory transports. Closing the returned ClientSession shuts down
// the paired server session cleanly without leaking background goroutines.
func ConnectInMemory(ctx context.Context, srv *sdkmcp.Server) (*sdkmcp.ClientSession, error) {
	if srv == nil {
		return nil, fmt.Errorf("mcp: server must not be nil")
	}

	clientTransport, serverTransport := sdkmcp.NewInMemoryTransports()
	serverSession, err := srv.Connect(ctx, serverTransport, nil)
	if err != nil {
		return nil, fmt.Errorf("mcp: connect in-memory server: %w", err)
	}

	client := sdkmcp.NewClient(&sdkmcp.Implementation{
		Name:    "airlock-in-memory-client",
		Version: "0.1.0",
	}, nil)
	clientSession, err := client.Connect(ctx, clientTransport, nil)
	if err != nil {
		_ = serverSession.Close()
		return nil, fmt.Errorf("mcp: connect in-memory client: %w", err)
	}
	return clientSession, nil
}

// NewStreamableHTTPHandlers returns separate Streamable HTTP MCP handlers for
// the Read-Tier and Write-Tier servers so they can be mounted at distinct routes
// or exposed as separate network services. Passing nil for a server yields a
// handler that safely responds with HTTP 400 Bad Request.
func NewStreamableHTTPHandlers(readSrv, writeSrv *sdkmcp.Server) (readHandler, writeHandler http.Handler) {
	readHandler = sdkmcp.NewStreamableHTTPHandler(func(*http.Request) *sdkmcp.Server {
		return readSrv
	}, nil)
	writeHandler = sdkmcp.NewStreamableHTTPHandler(func(*http.Request) *sdkmcp.Server {
		return writeSrv
	}, nil)
	return readHandler, writeHandler
}
