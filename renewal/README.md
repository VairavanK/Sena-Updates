# Sena feed renewal

GitHub Actions checks the Windows update feed every day at 03:37 UTC
(11:37 Singapore time). The workflow signs a 72-hour timestamp when the
current one has 48 hours or less remaining. It renews the snapshot when
it has less than 72 hours remaining, the next timestamp needs a later
expiry, or a newer offline targets file is ready. Snapshots last up to
seven days. Root and targets expiration limit both online roles.

Renewal runs from `main` in `VairavanK/Sena-Updates`. It uses only the
`SENA_TIMESTAMP_SIGNING_KEY` and `SENA_SNAPSHOT_SIGNING_KEY` repository
secrets. Each key is authorized for one role. The root and targets
signing keys stay in offline owner-controlled custody. The online
policy pins the shipped bootstrap root and the exact approved 2.8.6
installer entry.

## Monitoring and recovery

- Check **Actions → Renew Sena update metadata** for run status and
  the root, targets, timestamp and snapshot expiration times. A fresh
  feed can produce a successful run with no commit. No runner artifacts
  are retained.
- Investigate a failed or missing run before the displayed timestamp
  expires. For a fresh attempt use **Run workflow** on `main` with
  **force** enabled. Force renews the timestamp even when it is fresh.
  Scheduled events can be delayed, and GitHub can disable schedules in
  inactive public repositories. Re-enable the schedule then dispatch a
  run when necessary.
- A run can fail on a moved branch tip, missing repository permissions,
  inaccessible public bytes, or invalid metadata. If the snapshot
  already reached `main`, keep it. A new run verifies current `main`
  and chooses a version above every occupied snapshot number. If the
  timestamp already reached `main`, check the anonymous raw
  `/main/metadata/timestamp.json` and the metadata it references.
  GitHub raw caching can delay observation by about five minutes after
  the branch moves. A later run verifies anonymous bytes on a fresh feed
  without signing again when force is off.
  Keep historical root, snapshot and targets files available.
- Offline authorization approaching expiration generates a warning
  within seven days. The workflow fails if the selected targets or root
  have 48 hours or less remaining. Use the private offline custody
  procedure to sign a newer numbered targets file with the same exact
  approved installer and a new 90-day window. Publish the immutable
  file by fast-forward on `main` after review. A successful workflow
  links the verified newer file in a new snapshot and timestamp.
  This also recovers a feed whose previously linked targets expired,
  once the newer authorization is present and the root remains valid.
- For a new installer, review the installer receipt and exact signed
  installer entry, then stage the new authorization and matching policy
  together. For root expiry or compromise, use the private offline root
  procedure. Review and prove a forward-only recovery through installed
  client versions before publishing new trust metadata.

## Source and checks

Install the locked dependencies with
`npm ci --ignore-scripts --no-audit --no-fund` on Node 24.22.3.
Run `node --test renew.test.mjs` for signed fixture coverage. The
fixture suite uses ephemeral test keys. The workflow uses pinned
`actions/checkout` and `actions/setup-node` commits. Copy
`workflows/renew.yml` to `.github/workflows/renew.yml`, `.gitattributes`
to the artifact repository root, and the package, lockfile, JavaScript
and this README to `renewal/`. The attributes preserve exact metadata
bytes on Windows. If a checkout already converted line endings before
the attributes landed, take a fresh checkout for offline signing
preflight.
