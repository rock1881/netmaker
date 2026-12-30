# Netmaker Community Edition v1.8.5, rock1881 fork

A community modification of Netmaker CE v1.8.5, not an official Gravitl release.
Upstream base: `33388992fa752bb52addff9eaeb6b9b846c191a9`.

Source and downloads: https://github.com/rock1881/netmaker

## Changes from upstream

- One-way and two-way device policies are kept as configured.
- New WireGuard configs use the highest free IPv4 address.
- A device policy whose destination is an egress grants that egress only. It no
  longer opens the routing node's overlay address, other peers, or internet
  egress on gateways the policy does not name. User policies follow the same rule.
- A gateway that relays nodes forwards to them only what a policy allows, unless
  All Nodes is enabled.

## Netclient

Run the `rock1881/netclient` image with the same tag as the server on every
gateway:

```sh
docker pull ghcr.io/rock1881/netclient:<release tag>
```

Use `:main` with a `:main` server. The message format is the same as in v1.8.5, so
upstream Netclient v1.8.5 still connects and gets the corrected rules from the
server. It does not have the `NETMAKER-INET-GUARD` chain, the second layer on the
gateway that keeps an internet egress rule from opening the gateway or its peers.
Only the `rock1881/netclient` build has it.

## Container image

```sh
docker pull ghcr.io/rock1881/netmaker:<release tag>
```

Images cover Linux amd64 and arm64. `:latest` is the last release tag published,
`:main` follows the latest commit on `main`, and `:sha-<short commit>` pins one
commit.
Use the image in place of the Netmaker server image in an existing v1.8.5
deployment and keep your volumes, environment, reverse proxy and authentication
settings. Back up the database first.

To import the image from the release instead, check `SHA256SUMS`, then:

```sh
gzip -dc netmaker-<release tag>-docker-linux-amd64.tar.gz | docker load
```

## Standalone binary

`netmaker-<release tag>-linux-<arch>.tar.gz` contains the server and license. The
binary needs the musl loader, as in the upstream Alpine image.

## UI direction selector

The UI archive holds the patch and a helper that builds a local image from the
pinned upstream UI image:

```sh
mkdir netmaker-ui && cd netmaker-ui
tar -xzf ../netmaker-ui-<release tag>-patch.tar.gz
python3 build-ui.py --tag netmaker-ui:v1.8.5-acl
```

The helper stops if the upstream files differ from the reviewed ones. Upstream UI
licensing still applies; the release ships the patch, not the UI bundle.

## Policy behavior

- One-way allows connections the source opens, and their replies.
- Enabled policies add up. A matching two-way or All Nodes policy still allows
  both directions.
- To let a client reach both an egress and its routing node, name both in the
  policy.
- Stock CE converts one-way policies back to two-way at startup. Review active
  policies before going back to it.
