package protocol

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"sync/atomic"
	"time"
)

// DialFunc opens a transport connection to faultline-agent.
type DialFunc func(ctx context.Context) (net.Conn, error)

// Client talks JSON-RPC 2.0 to faultline-agent over a Unix domain socket or TCP/custom transport.
type Client struct {
	label   string
	dial    DialFunc
	timeout time.Duration
	nextID  atomic.Uint64
}

// NewClient creates a UDS JSON-RPC client for the given socket path.
func NewClient(socketPath string) *Client {
	return NewClientFromAddr("unix", socketPath)
}

// NewClientFromAddr creates a JSON-RPC client for any Go net.Dialer network/address (e.g. "unix" or "tcp").
func NewClientFromAddr(network, address string) *Client {
	return &Client{
		label:   fmt.Sprintf("%s://%s", network, address),
		timeout: 15 * time.Second,
		dial: func(ctx context.Context) (net.Conn, error) {
			dialer := &net.Dialer{Timeout: 15 * time.Second}
			return dialer.DialContext(ctx, network, address)
		},
	}
}

// NewClientWithDialer creates a JSON-RPC client using a custom dial function.
func NewClientWithDialer(label string, dial DialFunc) *Client {
	return &Client{
		label:   label,
		dial:    dial,
		timeout: 15 * time.Second,
	}
}

// Endpoint returns a human-readable description of the agent transport endpoint.
func (c *Client) Endpoint() string {
	return c.label
}

// Call sends a single JSON-RPC request and decodes the result into out (if non-nil).
func (c *Client) Call(ctx context.Context, method string, params any, out any) error {
	conn, err := c.dial(ctx)
	if err != nil {
		return fmt.Errorf("connect to faultline-agent at %s: %w", c.label, err)
	}
	defer conn.Close()

	deadline := time.Now().Add(c.timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)

	var rawParams json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return fmt.Errorf("marshal params: %w", err)
		}
		rawParams = b
	}

	req := Request{
		JSONRPC: JSONRPCVersion,
		ID:      c.nextID.Add(1),
		Method:  method,
		Params:  rawParams,
	}

	payload, err := json.Marshal(req)
	if err != nil {
		return fmt.Errorf("marshal request: %w", err)
	}
	payload = append(payload, '\n')

	if _, err := conn.Write(payload); err != nil {
		return fmt.Errorf("write request: %w", err)
	}

	reader := bufio.NewReader(conn)
	line, err := reader.ReadBytes('\n')
	if err != nil {
		return fmt.Errorf("read response: %w", err)
	}

	var resp Response
	if err := json.Unmarshal(line, &resp); err != nil {
		return fmt.Errorf("unmarshal response: %w", err)
	}
	if resp.Error != nil {
		return fmt.Errorf("agent error (%d): %s", resp.Error.Code, resp.Error.Message)
	}
	if out != nil && len(resp.Result) > 0 {
		if err := json.Unmarshal(resp.Result, out); err != nil {
			return fmt.Errorf("unmarshal result: %w", err)
		}
	}
	return nil
}

func (c *Client) Health(ctx context.Context) (*HealthResult, error) {
	var res HealthResult
	if err := c.Call(ctx, MethodHealth, nil, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

func (c *Client) Status(ctx context.Context) (*StatusResult, error) {
	var res StatusResult
	if err := c.Call(ctx, MethodStatus, nil, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

func (c *Client) InjectNetwork(ctx context.Context, spec NetworkFaultSpec) (*InjectResult, error) {
	var res InjectResult
	if err := c.Call(ctx, MethodNetInject, spec, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

func (c *Client) InjectDNS(ctx context.Context, spec DNSFaultSpec) (*InjectResult, error) {
	var res InjectResult
	if err := c.Call(ctx, MethodDNSInject, spec, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

func (c *Client) InjectDisk(ctx context.Context, spec DiskFaultSpec) (*InjectResult, error) {
	var res InjectResult
	if err := c.Call(ctx, MethodDiskInject, spec, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

func (c *Client) InjectCgroup(ctx context.Context, spec CgroupFaultSpec) (*InjectResult, error) {
	var res InjectResult
	if err := c.Call(ctx, MethodCgroupInject, spec, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

func (c *Client) PcapStart(ctx context.Context, params PcapStartParams) (*PcapResult, error) {
	var res PcapResult
	if err := c.Call(ctx, MethodPcapStart, params, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

func (c *Client) PcapStop(ctx context.Context) (*PcapResult, error) {
	var res PcapResult
	if err := c.Call(ctx, MethodPcapStop, nil, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

func (c *Client) Reset(ctx context.Context) (*ResetResult, error) {
	var res ResetResult
	if err := c.Call(ctx, MethodReset, nil, &res); err != nil {
		return nil, err
	}
	return &res, nil
}
