# Netmaker CE v1.8.5 directional device policies

This branch preserves the configured direction of network device policies
during migration. Direction 0 allows new connections from the source to the
destination. Direction 1 permits both directions. Keep normal connection
tracking for replies. Verify that no overlapping policy independently authorizes
the reverse path.

The server selects fine-grained rules on networks with one-way device policies,
including gateway peers. The UI patch updates the device create and edit forms
in two reviewed v1.8.5 assets. It checks the original bytes and fails on
unexpected inputs. Review it again before updating the upstream UI.

## Egress isolation

A device policy whose destination is an egress grants that egress only. The
source still peers with the routing node over WireGuard, but reaching the node's
own overlay address needs a policy that names the node, a tag on it, or all
resources. Default routes are never sent to NETMAKER-ACL-IN, which filters the
gateway's INPUT and mesh forwarding. Internet egress is allowed once, in
NETMAKER-ACL-FWD on the routing node, for the policy's sources.

Specific CIDRs of an egress that the gateway routes itself do stay in
NETMAKER-ACL-IN. Netclient checks that chain for the gateway's own LAN address and
for ranges on a Docker bridge.

## IPv4 address allocation

New WireGuard configs use the highest free IPv4 address in the network,
including gaps between existing configs. Both individual and bulk creation
use the same allocator. Node addresses grow from the low end. IPv6 keeps its
upstream allocation order. The two directions share the existing pool lock,
ledger and unique index. Installing this server leaves existing leases intact.
The change requires no schema migration or UI upgrade.

## Server and test fixtures

Run inside the Linux amd64 Go 1.26.0 builder with CGO, from the repository root.
The fixture directory also supplies the sibling Netclient integration tests.
Run the tests with a fresh SQLite data directory for each package. In a Docker
builder, mount tmpfs at /app/logic/data and /app/controllers/data when using
/app as the checkout root. Some upstream fixtures persist between runs.

```sh
mkdir -p .local-artifacts/release
export ACL_DIRECTION_FIXTURE_DIR="$PWD/.local-artifacts"
go test -tags "ce sqlite" ./orchestrator -run TestSqliteCENodeOrchestratorTestSuite -count=1
go test -tags ce ./controllers ./logic -run '(?i)(extclient|acl|cedirection|peer|exitnode|egress)' -count=1
CGO_ENABLED=1 go build -tags ce -ldflags="-s -w" -o .local-artifacts/release/netmaker .
```

## Build the images

From the checkout on a host with Docker, Python 3 and Node.js, use the base
images pinned in the Dockerfiles. Only copy the reviewed UI chunks into the
release directory alongside the server and its license.

```sh
set -eu
src=local/acl-direction
out=.local-artifacts/release
mkdir -p .local-artifacts/ui
cp LICENSE.md "$out/"
base=$(awk '/^FROM / {print $2}' "$src/Dockerfile.ui")
cid=$(docker create --platform linux/amd64 "$base")
trap 'docker rm "$cid" >/dev/null' EXIT
docker cp "$cid:/usr/share/nginx/html/assets" .local-artifacts/ui/
python3 "$src/patch-ui.py" .local-artifacts/ui/assets "$out"
for asset in "$out"/DeleteACLModal-*.js; do node --check "$asset"; done
docker build --platform linux/amd64 -f "$src/Dockerfile.server" -t local/netmaker-server:v1.8.5-acl-direction-reverse-ip "$out"
docker build --platform linux/amd64 -f "$src/Dockerfile.ui" -t local/netmaker-ui:v1.8.5-acl-direction "$out"
```

## Migration checks

For v1.7.0, take a consistent backup after stopping writes. Preserve the
configuration, database, deployment files and client identities. Rehearse on
a separate copy through the server from branch feat/acl-direction-v1.8.0
and then this server. Both migration processes run with no network and the
message queue disabled. Check SQLite integrity, migration jobs, ACL
direction, enabled state, selectors, ports, protocols, assigned exits, node
addresses, egress entries and external clients before deploying.

Use the official Linux client for host access. For nodes exposing Docker
services over the mesh, see the v1.8.5 Netclient branch and its packet tests.
Check real forward and reverse connections after deployment. A rollback after
removing old images requires restoring matching images as well as the saved
configuration and database. Keep all live backups and generated assets out of Git.
