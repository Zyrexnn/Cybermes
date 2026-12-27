package scope

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Runs scripts/guard_exec.sh with a stub validator (only 127.0.0.1 is in scope)
// and stub tools, so no network traffic is generated.
func TestGuardExecArgumentPolicy(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("guard_exec.sh needs a POSIX shell")
	}
	script, err := filepath.Abs("../../scripts/guard_exec.sh")
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	bin := filepath.Join(root, "bin")
	if err := os.Mkdir(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/usr/bin/env bash\n"+body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write("cybermes-mcp", `case "${!#}" in 127.0.0.1|http://127.0.0.1*) exit 0;; *) exit 2;; esac`)
	for _, tool := range []string{"nmap", "curl", "httpx", "nuclei", "katana", "ffuf", "subfinder", "sqlmap", "wget"} {
		write(tool, "echo RAN")
	}

	cases := []struct {
		args    string
		allowed bool
	}{
		{"nmap -A 127.0.0.1", true},
		{"nmap -sV -p 80,443 -T4 127.0.0.1", true},
		{"nmap -p80 127.0.0.1", true},
		{"curl -s -X POST -H X-Test:1 http://127.0.0.1/a", true},
		{"httpx -u http://127.0.0.1 -silent -rate-limit 10", true},
		{"nuclei -u http://127.0.0.1 -tags cve -c 5", true},
		{"katana -u http://127.0.0.1 -silent -depth 3", true},
		{"ffuf -u http://127.0.0.1/FUZZ -w words.txt -mc 200", true},
		{"sqlmap -u http://127.0.0.1/?id=1 --batch", true},

		{"nmap -A 8.8.8.8 127.0.0.1", false},
		{"nmap -b 8.8.8.8 127.0.0.1", false},
		{"nmap -iLtargets 127.0.0.1", false},
		{"nmap -iR 10 127.0.0.1", false},
		{"nmap 127.0.0.1/0", false},
		{"nmap 134744072 127.0.0.1", false},
		{"nmap 2001:4860:4860::8888 127.0.0.1", false},
		{"nmap 8.8.8.8 127.0.0.1", false},
		{"nmap --script=x 127.0.0.1", false},
		{"curl -L http://127.0.0.1", false},
		{"curl -x http://8.8.8.8 http://127.0.0.1", false},
		{"curl -K conf http://127.0.0.1", false},
		{"curl http://127.0.0.1 8.8.8.8", false},
		{"curl http://{127.0.0.1,8.8.8.8}/", false},
		{"httpx -u http://127.0.0.1,8.8.8.8", false},
		{"httpx -u http://127.0.0.1 -follow-redirects", false},
		{"httpx -l hosts.txt -u http://127.0.0.1", false},
		{"subfinder -d 8.8.8.8", false},
		{"sqlmap -u http://127.0.0.1 -m urls.txt", false},
		{"wget http://127.0.0.1", false},
		{"curl -s", false},
	}
	for _, tc := range cases {
		fields := strings.Fields(tc.args)
		fields[0] = filepath.Join(bin, fields[0])
		cmd := exec.Command("bash", append([]string{script}, fields...)...)
		cmd.Env = append(os.Environ(), "CYBERMES_DIR="+root)
		out, err := cmd.CombinedOutput()
		ran := err == nil && strings.Contains(string(out), "RAN")
		if ran != tc.allowed {
			t.Errorf("%q: ran=%v, want %v: %s", tc.args, ran, tc.allowed, out)
		}
	}
}
