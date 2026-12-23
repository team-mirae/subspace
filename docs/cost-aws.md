# What a subspace network costs on AWS

Prices are AWS on-demand list prices in USD as assumed on 2026-12-10: the instance and EBS
rates are the ones fetched from the AWS Price List API on 2026-12-06 for the previous version
of this page, not fetched again. They are for what `scripts/deploy-next.sh` builds with its
defaults ([`deploy-next.md`](deploy-next.md)): `deploy/next/base.yaml` once, and
`deploy/next/host.yaml` once per role. A month is 730 hours. Taxes (e.g. 10% VAT in Korea and
Japan) are not included. Re-check before budgeting: prices change, and regions differ.

## Summary

The usual network: a master, one AWS relay and one midway in the same region, each on its
own instance, all traffic within AWS's free 100 GB/month of internet egress.

| Region | t4g.small / month | One host | **Master + relay + midway + base** | Egress $/GB (after 100 GB free) | With the relay at its default cap (300 GB/month) |
|---|---|---|---|---|---|
| **Seoul** (`ap-northeast-2`) | $15.18 | $20.39 | **$61.67** | $0.126 | $86.87 |
| **Tokyo** (`ap-northeast-1`) | $15.77 | $21.06 | **$63.68** | $0.114 | $86.48 |
| Osaka (`ap-northeast-3`) | $15.91 | $21.20 | **$64.10** | $0.114 | $86.90 |
| **Singapore** (`ap-southeast-1`) | $15.48 | $20.77 | **$62.81** | $0.120 | $86.81 |
| Hong Kong (`ap-east-1`) | $16.94 | $22.38 | **$67.64** | $0.120 | $91.64 |
| Sydney (`ap-southeast-2`) | $15.48 | $20.77 | **$62.81** | $0.114 | $85.61 |
| Mumbai (`ap-south-1`) | $8.18 | $13.39 | **$40.67** | $0.109 | $62.53 |
| N. Virginia (`us-east-1`) | $12.26 | $17.29 | **$52.37** | $0.090 | $70.37 |
| Oregon (`us-west-2`) | $12.26 | $17.29 | **$52.37** | $0.090 | $70.37 |
| Frankfurt (`eu-central-1`) | $14.02 | $19.29 | **$58.37** | $0.090 | $76.37 |
| London (`eu-west-2`) | $13.72 | $18.95 | **$57.35** | $0.090 | $75.35 |

- **One host** is one `host.yaml` stack with its Elastic IP: the instance, two 8 GB gp3
  volumes, one public IPv4 address and one alarm (line items below). The three roles cost
  the same.
- **Master only, no AWS relay or midway** (a relay on a box you already have, e.g.
  `deploy/relay-container/`, and no public routes): one host plus the base stack, about
  **$21–23/month** in East Asia and Singapore.
- **The stack kept for release signing** (`deploy/aws/hyperspace.yaml`, only if you publish
  client releases; [`deploy-aws.md`](deploy-aws.md)): about **$3/month** more with its old
  coordinator instance stopped, about $24 with it running (below).
- **Choosing a region**: price differs by a few dollars a month across East Asia; pick the
  region closest to most nodes. Relayed traffic takes two trips through the relay, so relay
  latency matters more than the master's.

## Line items

### Each host (`deploy/next/host.yaml`: master, relay or midway)

| Item | Quantity | Seoul | Notes |
|---|---|---|---|
| EC2 `t4g.small` (Linux, on-demand) | 730 h | $15.18 | $0.0208/h. `deploy-next.sh host` always builds a t4g.small. CPU credits are `standard`: a host that runs out of credits is slowed to its baseline (20% of 2 vCPUs), never billed extra. |
| EBS gp3 root volume | 8 GB | $0.73 | $0.0912/GB-month; encrypted with the account's default EBS key (no charge) |
| EBS gp3 data volume | 8 GB (`DataSizeGiB`) | $0.73 | Kept when the stack is deleted or the instance replaced (`DeletionPolicy: Retain`) |
| Public IPv4 address | 730 h | $3.65 | $0.005/h in every region. The role's Elastic IP once `takeover` has moved it here; before that, the address the instance got at launch, billed the same. |
| CloudWatch alarm (recover on system check failure) | 1 | $0.10 | The first 10 alarms of an account are free |
| Internet egress | see below | $0 – $$ | The only cost that scales with use |
| **Total (≤100 GB egress)** | | **$20.39** | |

### Base stack (`deploy/next/base.yaml`, once)

| Item | Quantity | Seoul | Notes |
|---|---|---|---|
| Secrets Manager secret (the master's KEK) | 1 | $0.40 | Read when the master is first installed; API calls are a fraction of a cent |
| S3 bucket: `artifacts/` | ~80 MB per pushed build | ~$0.05 | Each `deploy-next.sh push` adds one version (linux arm64 and amd64, the macOS client); current objects are kept until you delete them, replaced ones for 30 days |
| S3 bucket: `backups/` | one master backup a day, kept 365 days | ~$0.05 | Backups are kilobytes to a few megabytes each |
| S3 requests, transfer to the instances | — | ~$0 | Transfer from S3 to an instance in the same region is free |
| **Total** | | **~$0.50** | |

### Alert stacks (`deploy-next.sh alerts`, optional)

| Item | Quantity | Any region | Notes |
|---|---|---|---|
| CloudTrail, management events | one trail | $0 | The first copy of them is free. If the account has a trail that records them already, a second copy is $2.00 per 100,000 events: `ALERT_TRAIL=data-only` records none. |
| CloudTrail, data events of `backups/` | an upload a day, and whatever reads there are | ~$0 | $0.10 per 100,000 events; no other object is recorded |
| CloudWatch alarms (undelivered alerts) | 2 | $0.20 | $0.10 each; the first 10 alarms of an account are free |
| S3 bucket for the trail's logs, kept 400 days | a small file every few minutes and region in use | ~$0.05–0.30 | Grows with what the account does, not with the network |
| EventBridge rules, SNS mail, SQS | two daily messages and the alerts | $0 | Events of AWS's own services are free, as are the first 1,000 mails and a million queue requests a month |
| **Total** | | **~$0.25–0.50** | |

Not in the summary above. `ALERT_EMAIL=none` does without.

No KMS key of its own: the bucket uses S3-managed encryption, the secret the account's default
Secrets Manager key, the volumes the default EBS key, all without a monthly charge.

### Elastic IPs

`deploy-next.env` names three existing Elastic IPs (`EIP_MASTER`, `EIP_RELAY`, `EIP_MIDWAY`).
**Every Elastic IP is billed, $0.005/h ($3.65/month), whether it is attached to an instance or
not.** No stack owns or releases one, and `takeover` only moves them, so an address you no
longer use costs $3.65/month until you release it yourself (`aws ec2 release-address`; a
released address is gone for good). The host table above counts each role's address once, on
its instance.

### The release-signing stack (`deploy/aws/hyperspace.yaml`), if kept

Only for publishing client releases (`scripts/publish.sh`; see
[`deploy-aws.md`](deploy-aws.md)). Its instance, the old coordinator, is no longer used.

| Item | Quantity | Seoul | Notes |
|---|---|---|---|
| KMS keys (release Ed25519 + ML-DSA-65) | 2 | $2.00 | $1/key-month; signing requests are cents a year |
| KMS key for the root volume (`HardenedInstance=true` only) | 0–1 | $0–1.00 | |
| Secrets Manager (the old KEK) | 1 | $0.40 | |
| CloudWatch alarms | 2 | $0.20 | Undelivered alerts; surplus CPU credits |
| S3 (old backups, CloudTrail logs), SNS, SQS, EventBridge | — | ~$0.50 | Alerts are a few emails a day, more while `deploy-next.sh` runs (its Systems Manager calls are reported) |
| CloudTrail | 1 trail | $0 | Free **if it is the account's only trail with management events**; see below |
| EC2 Instance Connect Endpoint | 1 | $0 | No charge |
| **Total, old instance stopped** | | **~$3.10** | |
| The old instance, if left running: `t4g.small`, 20 GB gp3 root, a public IPv4 address | | +$20.65 | Stopping it ends the instance and address charges; the 20 GB volume ($1.82) stays |

The `us-east-1` IAM alert stack (`deploy/aws/iam-alerts.yaml`), if deployed with it: about $0.10 a
month. (The alert stacks above are for a network without this one.)

## Data transfer: the variable part

- AWS gives **100 GB/month of internet egress free**, summed over all regions and services
  of the account. Traffic into AWS is free.
- Direct node-to-node traffic never touches AWS. Only **relayed** traffic does: each relayed
  byte enters the relay and leaves it once (billed once, as egress).
- What leaves the relay per packet, IPv4 and UDP headers included, for a node that takes the
  compact form (relay and node on v0.5.19 or later, [`relay.md`](relay.md) "Compact
  Deliver"; before it in brackets): a full 1280-byte packet 1352 bytes (1401), a TCP ACK 135
  (185).
- **A relayed pair costs something while idle too**: nodes agree on a new PSK every 30 s, used or
  not, and through a relay each exchange is 7.5 to 8.0 KB of egress, depending on the forms its two
  nodes and the relay take. With WireGuard's own handshakes that is about 0.7 GB a month per pair.
  A pair with a direct path costs nothing here, as long as the exchange uses that path as well:
  `subspace status --json` shows `pq_path` `wireguard` or `direct`, not `relay`. Clients that don't list `pq-wg-port` yet, and kernel WireGuard, need the
  exchange's own port (WireGuard's + 1) open for that where WireGuard's is.
- The relay's **daily cap** bounds what it forwards. `deploy-next.sh` sets it from `RELAY_CAP`,
  **default `10GB`** (the relay's own default, without deploy-next, is `1GB`): up to about
  300 GB/month. At that the bill grows by 200 GB × the egress price: +$25.20 in Seoul, +$22.80
  in Tokyo, +$24.00 in Singapore (the last column above). At `1GB` a day the relay stays
  inside the free tier.
- What the relay answers by itself (handshakes, refusals, echo) isn't counted by the cap but is
  billed. The host stack has no egress alarm; watch `relay status` and `master relay list`, or
  the bill.
- **midway**: every byte it sends, to a browser or on to a node, is egress. Public routes
  that serve large downloads or uploads count in full.
- The master sends maps, sign-in pages and releases: a few GB a month, inside the free tier. A
  client update is about half a megabyte when the client runs one of the three releases before
  the new one (it downloads the difference), and about 4 MB otherwise, for a first update from a
  build of your own for example.
- Maps go to a node as what changed in the one it holds, about 6 kB each on the wire, most of it
  the signature. With two nodes in three changing networks 12 times and sleeping 8 times a day,
  that is about 0.1 GB a month for 12 nodes of one owner, 1 GB for 100 nodes of ten owners and
  5 GB for 100 nodes of one owner. Clients older than this take maps whole, gzipped: about 0.2,
  1.5 and 30 GB.
- midway compresses what a `public` route sends only if the route says so (`-compress`,
  [`spec.md`](spec.md)): text and JSON leave at a quarter of their size. Set it on public routes
  whose upstream doesn't compress by itself and whose pages hold no secret next to text the
  visitor chooses. What midway has no memory for compressing at a busy moment leaves as it is.
- Egress prices for the first 10 TB/month: Seoul $0.126, Tokyo/Osaka/Sydney $0.114,
  Singapore/Hong Kong $0.120, Mumbai $0.1093, US/EU regions $0.090 per GB.

## Things that can make it cost more

- **The old instances during a takeover.** `deploy-next.sh takeover` leaves the instance that
  held the address running; it keeps costing its instance and volumes, and the public IPv4
  address it gets in place of the Elastic IP (if its subnet gives instances one). Stop it once you no longer need to roll back.
- **Retained resources after deletion.** Deleting a host stack keeps its data volume
  ($0.73/month in Seoul); deleting the base stack keeps the bucket and the KEK secret.
  Elastic IPs keep costing until released (above).
- **A second CloudTrail trail.** The release-signing stack and `deploy-next.sh alerts` each create
  a multi-region trail with management events. If the account already has one, the second one's are billed
  at $2.00 per 100,000 events. In a quiet, dedicated account that is cents; in a busy shared
  account it can be tens of dollars.
- **A bigger instance.** `deploy-next.sh host` builds t4g.small; a larger type set by hand
  in the stack costs accordingly (t4g.medium is twice the price).
- **Free-tier credits**: new accounts may get credits that hide all of this for a while; budget
  for list prices.

## Saving money

- **Compute Savings Plan or 1-year Reserved Instances** on the t4g.small instances: they are
  about three quarters of the bill, and these discounts are substantial for steady 24/7 use.
  Check the current rate in the console before committing.
- **Relay elsewhere**: a relay container on a server you already pay for removes a host
  (~$20/month); keep the AWS relay only if you want a second, always-on path.
- **No midway** if you publish no routes: one host less.
- **Keep the cap low** unless you need heavy relayed traffic; most node pairs connect directly.
- **Release Elastic IPs you no longer need**, and stop or terminate old instances after a
  takeover.
