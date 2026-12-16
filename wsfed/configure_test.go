// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package wsfed_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestConfigureSignalsBehavior(t *testing.T) {
	root := filepath.Join("..")
	script := filepath.Join(root, "scripts", "configure_iya_sts.py")
	if _, err := os.Stat(script); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name, body string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return path
	}
	base := `{
  "realm": "http://localhost:3000/",
  "replyUrl": "http://localhost:3000/wsfed",
  "privateKey": "generated/rp.key",
  "certificate": "generated/rp.crt",
  "idpMetadata": "generated/idp-metadata.xml",
  "idpCa": "generated/idp-ca.pem"
}`
	config := write("wsfed.json", base)
	withSSF := write("wsfed-ssf.json", strings.Replace(base, "\n}", ",\n  \"ssf\": {\"transmitter\": \"https://localhost:8081\"}\n}", 1))
	off := write("off.json", strings.Replace(base, "\n}", ",\n  \"signals\": false,\n  \"ssf\": {\"transmitter\": \"https://localhost:8081\"}\n}", 1))
	on := write("on.json", strings.Replace(base, "\n}", ",\n  \"signals\": true,\n  \"ssf\": {\"transmitter\": \"https://localhost:8081\"}\n}", 1))
	bad := write("bad.json", strings.Replace(base, "\n}", ",\n  \"signals\": \"no\"\n}", 1))
	code := `
import json, sys
sys.path.insert(0, sys.argv[1])
from configure_iya_sts import files_of, plan_for
base, with_ssf, off, on, bad = sys.argv[2:]
files = files_of(base)
ssf = files_of(with_ssf)
assert any(call["path"].endswith("/applications/issue-tls-client-certificate") for call in plan_for(ssf, "https://localhost:8081", ""))
assert not any(call["path"].endswith("/applications/add-certificate") for call in plan_for(ssf, "https://localhost:8081", ""))
assert not any(call["path"].endswith("/applications/issue-tls-client-certificate") for call in plan_for(files, "https://localhost:8081", ""))
assert not any("/policies/define-person-attribute" in call["path"] for call in plan_for(ssf, "https://localhost:8081", "user"))
assert any("/policies/define-person-attribute" in call["path"] for call in plan_for(ssf, "https://localhost:8081", "user", True))
issued = [call for call in plan_for(ssf, "https://localhost:8081", "") if call["path"].endswith("/applications/issue-tls-client-certificate")]
assert issued[0]["body"]["label"] == "wsfed-caep-go demo SSF receiver"
assert issued[0]["body"]["password"] == "<one-time, generated>"
from configure_iya_sts import orders_policy, pep_plan
alfa = orders_policy()
assert "urn:example:acr" in alfa and "attr1" in alfa and "abc123" in alfa
plan = "\n".join(pep_plan(ssf, "https://localhost:8081", "pep-wsfed-caep-go-demo", "local"))
assert "subject.acr" in plan and "urn:example:acr" in plan
assert "wsfed-caep-nodejs" not in plan and "CN=localhost" not in plan
off_files = files_of(off)
assert off_files["signals"] is False
assert off_files["ssf_transmitter"] == "https://localhost:8081"
assert off_files["realm"] == "http://localhost:3000/"
assert off_files["reply_url"] == "http://localhost:3000/wsfed"
assert not any(call["path"].endswith("/applications/issue-tls-client-certificate") for call in plan_for(off_files, "https://localhost:8081", ""))
assert not any(call["path"].endswith("/applications/add-certificate") for call in plan_for(off_files, "https://localhost:8081", ""))
assert not any(call["path"].endswith("/roles/add-member") for call in plan_for(off_files, "https://localhost:8081", ""))
assert "signals" not in files_of(on)
assert any(call["path"].endswith("/applications/issue-tls-client-certificate") for call in plan_for(files_of(on), "https://localhost:8081", ""))
assert not any(call["path"].endswith("/applications/add-certificate") for call in plan_for(files_of(on), "https://localhost:8081", ""))
try:
    files_of(bad)
except ValueError as err:
    assert str(err) == "signals must be true or false", str(err)
else:
    raise SystemExit("signals string was accepted")
print("ok")
`
	cmd := exec.Command("python3", "-c", code, filepath.Dir(script), config, withSSF, off, on, bad)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(string(out), "ok") {
		t.Fatal(string(out))
	}
}

// TestConfigureTransactionIdentifiers runs the install script's
// Iya-Transaction-ID tests against a stubbed HTTP layer: a marked /admin-api
// call carries a fresh identifier made with the calling token, an unmarked one
// carries none, and with no index or a refused create the call goes without it.
func TestConfigureTransactionIdentifiers(t *testing.T) {
	script := filepath.Join("..", "scripts", "test_configure_transactions.py")
	out, err := exec.Command("python3", script).CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(string(out), "OK") {
		t.Fatalf("no OK in\n%s", out)
	}
}
