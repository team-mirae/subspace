// SPDX-License-Identifier: BSD-2-Clause

package coord_test

import (
	"bytes"
	"encoding/json"
	"io"
)

// postQuiet posts body as n and returns the status, or 0 if the request
// failed: for calls made from goroutines, where the test can't be failed.
func postQuiet(n *node, url string, body any) int {
	b, _ := json.Marshal(body)
	resp, err := n.client.Post(url, "application/json", bytes.NewReader(b))
	if err != nil {
		return 0
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}
