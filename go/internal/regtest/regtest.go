// Package regtest runs a Zakura node on Regtest for tests. VB_ZAKURAD names the zakurad
// binary; `make test-regtest` sets it, and tests skip without it.
package regtest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// TransparentMiner receives block 1, whose coinbase cannot pay a PQ address. It is the
// miner address of Zakura's Regtest end-to-end configuration.
const TransparentMiner = "tmJymvcUCn1ctbghvTJpXBwHiMEB8P6wxNV"

// Node is a running zakurad.
type Node struct {
	t   testing.TB
	URL string
	log string
}

// Call calls method and returns its raw result.
func (n *Node) Call(method string, params ...any) (json.RawMessage, error) {
	if params == nil {
		params = []any{}
	}
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	resp, err := http.Post(n.URL, "application/json", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var out struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf("%s: %s: %w", method, resp.Status, err)
	}
	if out.Error != nil {
		return nil, fmt.Errorf("%s: %d %s", method, out.Error.Code, out.Error.Message)
	}
	return out.Result, nil
}

// Must calls method and decodes the result into result, or fails the test with the end
// of the node's log.
func (n *Node) Must(result any, method string, params ...any) {
	n.t.Helper()
	raw, err := n.Call(method, params...)
	if err == nil && result != nil {
		err = json.Unmarshal(raw, result)
	}
	if err != nil {
		n.Fail(err)
	}
}

// Fail fails the test with err and the end of the node's log.
func (n *Node) Fail(err error) {
	n.t.Helper()
	log, _ := os.ReadFile(n.log)
	if len(log) > 4000 {
		log = log[len(log)-4000:]
	}
	n.t.Fatalf("%v\n--- end of zakurad log ---\n%s", err, log)
}

// UTXO is one entry of getaddressutxos.
type UTXO struct {
	Address     string `json:"address"`
	TxID        string `json:"txid"`
	OutputIndex uint32 `json:"outputIndex"`
	Satoshis    uint64 `json:"satoshis"`
	Height      uint32 `json:"height"`
}

// UTXOs returns the unspent coins of address.
func (n *Node) UTXOs(address string) []UTXO {
	n.t.Helper()
	var out []UTXO
	n.Must(&out, "getaddressutxos", map[string]any{"addresses": []string{address}})
	return out
}

func freePort(t testing.TB) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// config is a Regtest node that keeps its state in dir and mines to minerAddress.
//
// NU6.1 activates at height 1 and NU8 at height 2. Consensus requires the NU6.1
// activation block to pay a lockbox disbursement, and a coinbase that pays one cannot be
// v7, so it cannot pay a PQ address. The funding stream fills the lockbox for the
// disbursement, as in Zakura's own Regtest PQ test.
func config(dir string, p2p, rpc int, minerAddress string) string {
	return fmt.Sprintf(`[network]
network = "Regtest"
listen_addr = "127.0.0.1:%d"
p2p_stack = "legacy"
cache_dir = false
initial_testnet_peers = []

[network.testnet_parameters]
lockbox_disbursements = [{ address = "t2RnBRiqrN1nW4ecZs1Fj3WWjNdnSs4kiX8", amount = 1000000 }]
funding_streams = [
  { height_range = { start = 1, end = 1000 }, recipients = [{ receiver = "Deferred", numerator = 1 }] },
]

[network.testnet_parameters.activation_heights]
NU5 = 1
"NU6.1" = 1
NU8 = 2

[state]
cache_dir = %q

[consensus]
checkpoint_sync = false

[mempool]
debug_enable_at_height = 0

[rpc]
listen_addr = "127.0.0.1:%d"
enable_cookie_auth = false

[mining]
internal_miner = false
miner_address = %q

[tracing]
use_color = false
`, p2p, filepath.Join(dir, "state"), rpc, minerAddress)
}

// Start starts zakurad with its state in dir, mining to minerAddress. The returned
// function stops it, and the test's cleanup stops it too.
func Start(t testing.TB, dir, minerAddress string) (*Node, func()) {
	t.Helper()
	bin := os.Getenv("VB_ZAKURAD")
	if bin == "" {
		t.Skip("VB_ZAKURAD is not set; `make test-regtest` sets it")
	}
	rpc := freePort(t)
	path := filepath.Join(dir, "zakurad.toml")
	if err := os.WriteFile(path, []byte(config(dir, freePort(t), rpc, minerAddress)), 0o600); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(dir, "zakurad.log")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "--config", path, "start")
	cmd.Stdout, cmd.Stderr = logFile, logFile
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(exited) }()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			// An interrupt lets zakurad flush its state before a restart reads it.
			_ = cmd.Process.Signal(os.Interrupt)
			select {
			case <-exited:
			case <-time.After(30 * time.Second):
				_ = cmd.Process.Kill()
				<-exited
			}
			logFile.Close()
		})
	}
	t.Cleanup(stop)
	n := &Node{t: t, URL: fmt.Sprintf("http://127.0.0.1:%d/", rpc), log: logPath}
	deadline := time.Now().Add(90 * time.Second)
	for {
		_, err := n.Call("getblockcount")
		if err == nil {
			return n, stop
		}
		select {
		case <-exited:
			n.Fail(fmt.Errorf("zakurad exited: %w", err))
		case <-time.After(250 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			n.Fail(fmt.Errorf("zakurad did not answer RPC: %w", err))
		}
	}
}

// StartMiningTo starts a node in dir that mines blocks 2 to 102 to address, a PQ
// address. It mines block 1 to TransparentMiner, then restarts mining to address. Block
// 2's coinbase is spendable when Start returns, at height 102: a coinbase output matures
// after 100 blocks.
func StartMiningTo(t testing.TB, dir, address string) *Node {
	t.Helper()
	n, stop := Start(t, dir, TransparentMiner)
	n.Must(nil, "generate", 1)
	// zakurad writes non-finalized blocks to disk at most once every 5 seconds, and block
	// 1 must survive the restart.
	time.Sleep(6 * time.Second)
	stop()
	n, _ = Start(t, dir, address)
	var height uint32
	n.Must(&height, "getblockcount")
	if height != 1 {
		n.Fail(fmt.Errorf("the restarted node is at height %d, not 1", height))
	}
	n.Must(nil, "generate", 101)
	return n
}
