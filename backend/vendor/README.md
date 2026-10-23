# Vendored packages

Packages the backend needs that are not on PyPI. They are installed from the
wheel files here, so a Docker build needs no access to the internal GitLab.
`uv.lock` pins each wheel by its SHA-256.

| Wheel | Source | Commit |
|---|---|---|
| `pyr7ivm-0.1.0-py3-none-any.whl` | `git@git.test.bg-kliniken.de:location/bgkit/cyber-security/pyr7ivm.git` | `0773e286275e237919aea9f9d6c5a62aeb663009` |

To update pyR7ivm, build the wheel from a clean clone of the commit you want,
replace the file here, update the table, and refresh the lock:

```sh
git clone git@git.test.bg-kliniken.de:location/bgkit/cyber-security/pyr7ivm.git /tmp/pyr7ivm
git -C /tmp/pyr7ivm checkout <commit>
(cd /tmp/pyr7ivm && uv build --wheel --out-dir /tmp/pyr7ivm-dist)
cp /tmp/pyr7ivm-dist/pyr7ivm-*.whl backend/vendor/
cd backend && uv lock
```

If the version number changes, change the file name in `pyproject.toml`
(`[tool.uv.sources]`) as well.
