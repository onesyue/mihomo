package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	C "github.com/metacubex/mihomo/constant"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
	"github.com/stretchr/testify/require"
)

func startContainer(cfg *container.Config, hostCfg *container.HostConfig, name string) (string, error) {
	c, err := client.NewClientWithOpts(client.FromEnv, client.WithAPIVersionNegotiation())
	if err != nil {
		return "", err
	}
	defer c.Close()

	if !isDarwin {
		hostCfg.NetworkMode = "host"
	}

	created, err := c.ContainerCreate(context.Background(), client.ContainerCreateOptions{
		Config:     cfg,
		HostConfig: hostCfg,
		Name:       name,
	})
	if err != nil {
		return "", err
	}

	if _, err = c.ContainerStart(context.Background(), created.ID, client.ContainerStartOptions{}); err != nil {
		_, _ = c.ContainerRemove(context.Background(), created.ID, client.ContainerRemoveOptions{Force: true})
		return "", err
	}

	response, err := c.ContainerAttach(context.Background(), created.ID, client.ContainerAttachOptions{
		Stdout: true,
		Stderr: true,
		Logs:   true,
	})
	if err != nil {
		_, _ = c.ContainerRemove(context.Background(), created.ID, client.ContainerRemoveOptions{Force: true})
		return "", err
	}

	go func() {
		defer response.Close()
		response.Reader.WriteTo(os.Stderr)
	}()

	return created.ID, nil
}

func cleanContainer(id string) error {
	c, err := client.NewClientWithOpts(client.FromEnv, client.WithAPIVersionNegotiation())
	if err != nil {
		return err
	}
	defer c.Close()

	removeOpts := client.ContainerRemoveOptions{Force: true}
	_, err = c.ContainerRemove(context.Background(), id, removeOpts)
	return err
}

// The interop peer may reach only the socket opened by the test harness.
func xrayEchoConfig(t *testing.T, name string) string {
	t.Helper()
	path := C.Path.Resolve(name)
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	var config map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(data, &config))
	var outbounds []map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(config["outbounds"], &outbounds))
	require.Len(t, outbounds, 1)
	outbound := outbounds[0]
	require.JSONEq(t, `"freedom"`, string(outbound["protocol"]))
	settings := make(map[string]json.RawMessage)
	if raw, ok := outbound["settings"]; ok {
		require.NoError(t, json.Unmarshal(raw, &settings))
	}
	require.NotContains(t, settings, "finalRules")
	settings["finalRules"] = json.RawMessage(fmt.Sprintf(
		`[{"action":"allow","ip":[%q],"port":"10001"},{"action":"block"}]`, localIP.String()))
	outbound["settings"], err = json.Marshal(settings)
	require.NoError(t, err)
	config["outbounds"], err = json.Marshal(outbounds)
	require.NoError(t, err)

	data, err = json.Marshal(config)
	require.NoError(t, err)
	return writePeerConfig(t, path, data)
}

func singBoxUoTConfig(t *testing.T) string {
	t.Helper()
	path := C.Path.Resolve("sing-box-shadowsocks-uot.json")
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	address := "127.0.0.1"
	if isDarwin {
		// Docker Desktop forwards the host's loopback port into the container.
		address = "0.0.0.0"
	}
	slot := []byte("$TEST_LISTEN_ADDRESS")
	require.Equal(t, 1, bytes.Count(data, slot))
	return writePeerConfig(t, path, bytes.ReplaceAll(data, slot, []byte(address)))
}

func writePeerConfig(t *testing.T, path string, data []byte) string {
	t.Helper()
	// Sibling containers bind-mount this path from the Docker host.
	f, err := os.CreateTemp(filepath.Dir(path), ".peer-*.json")
	require.NoError(t, err)
	t.Cleanup(func() { os.Remove(f.Name()) })
	_, err = f.Write(data)
	closeErr := f.Close()
	require.NoError(t, err)
	require.NoError(t, closeErr)
	return f.Name()
}
