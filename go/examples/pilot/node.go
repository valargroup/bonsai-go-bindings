package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"
)

// node is a JSON-RPC client of a Zakura node.
type node struct {
	url      string
	user     string
	password string
	client   http.Client
}

// newNode returns a client of the node at url. cookie, if set, names the node's RPC
// cookie file, which holds `__cookie__:<password>`.
func newNode(url, cookie string) (*node, error) {
	n := &node{url: url, client: http.Client{Timeout: time.Minute}}
	if cookie != "" {
		b, err := os.ReadFile(cookie)
		if err != nil {
			return nil, err
		}
		user, password, ok := strings.Cut(strings.TrimSpace(string(b)), ":")
		if !ok {
			return nil, fmt.Errorf("the cookie file %s holds no user:password", cookie)
		}
		n.user, n.password = user, password
	}
	return n, nil
}

func (n *node) call(result any, method string, params ...any) error {
	if params == nil {
		params = []any{}
	}
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, n.url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if n.user != "" {
		req.SetBasicAuth(n.user, n.password)
	}
	resp, err := n.client.Do(req)
	if err != nil {
		return err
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
		return fmt.Errorf("%s: %s: %w", method, resp.Status, err)
	}
	if out.Error != nil {
		return fmt.Errorf("%s: %d %s", method, out.Error.Code, out.Error.Message)
	}
	if result == nil {
		return nil
	}
	return json.Unmarshal(out.Result, result)
}

// utxo is one entry of getaddressutxos.
type utxo struct {
	Address     string `json:"address"`
	TxID        string `json:"txid"`
	OutputIndex uint32 `json:"outputIndex"`
	Satoshis    uint64 `json:"satoshis"`
	Height      uint32 `json:"height"`
}

func (n *node) utxos(addresses []string) ([]utxo, error) {
	var out []utxo
	err := n.call(&out, "getaddressutxos", map[string]any{"addresses": addresses})
	return out, err
}

func (n *node) height() (uint32, error) {
	var h uint32
	err := n.call(&h, "getblockcount")
	return h, err
}

// rawTransaction returns the transaction with the display-order ID txid.
func (n *node) rawTransaction(txid string) ([]byte, error) {
	var s string
	if err := n.call(&s, "getrawtransaction", txid, 0); err != nil {
		return nil, err
	}
	return hex.DecodeString(s)
}

// send broadcasts a transaction and returns its display-order ID.
func (n *node) send(raw []byte) (string, error) {
	var txid string
	err := n.call(&txid, "sendrawtransaction", hex.EncodeToString(raw))
	return txid, err
}
