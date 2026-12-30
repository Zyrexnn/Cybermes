## 📝 Description of Changes

<!-- Provide a concise summary of the problem this PR addresses and what changes were made. -->

### 🎯 Type of Change
- [ ] 🐛 Bug fix (non-breaking change fixing an existing issue)
- [ ] ✨ New feature (non-breaking change adding new functionality or tool)
- [ ] 📚 Documentation / Skill reference update
- [ ] ⚡ Performance / Docker runtime optimization
- [ ] 🧹 Code refactor or maintenance

---

## 🧪 Verification & Testing

- [ ] Go checks pass (if Go code changed): `go vet ./pkg/... ./cmd/... ./tests/bench/... && go test -race ./pkg/... ./tests/bench/...`
- [ ] Node MCP tests pass (if `npm/` changed): `node npm/test.js`
- [ ] Python & skill checks pass (if scripts/skills changed): `python3 -m unittest tests/test_setup_mcp.py -v && python3 tools/validate_skills.py`
- [ ] Shell syntax passes (if `.sh` changed): `bash -n setup.sh tools/update_tools.sh`
- [ ] Tested locally / against the mock application (`examples/mock_vulnerable_app.py`) when applicable

---

## 🛡️ Security & Quality Checklist

- [ ] **Zero Target Data**: Verified that NO real domains, production IPs, live credentials, or confidential target details are present.
- [ ] **Safe Testing**: Changes adhere to non-destructive testing principles.
- [ ] **Clean Commits**: Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/).
- [ ] Ready for maintainer review.
