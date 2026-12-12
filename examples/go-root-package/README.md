# Go root-package JUnit binding example

A minimal Go module whose test lives in the module root. The test carries an explicit
`junit=` binding so tsumikai can match its JUnit result to `CTL-TENANT-ISOLATION`.

Full walkthrough: [docs/go-root-package.md](../../docs/go-root-package.md).

From the repository root, with tsumikai installed:

```bash
tsumikai check --repo examples/go-root-package --full \
  --junit examples/go-root-package/evidence/junit.xml                  # green: identity matched
tsumikai check --repo examples/go-root-package --full \
  --junit examples/go-root-package/evidence/unmatched-junit.xml        # amber: identity not matched
```
