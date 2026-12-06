# What a subspace network costs on AWS

Prices are AWS on-demand list prices in USD from the AWS Price List API, fetched 2026-12-06,
for the resources `deploy/aws/hyperspace.yaml` and `deploy/aws/relay.yaml` create with their
defaults. A month is 730 hours. Taxes (e.g. 10% VAT in Korea and Japan) are not included.
Re-check before budgeting: prices change, and new regions differ.

## Summary

The usual network: one coordinator and one AWS relay in the same region, all traffic within
AWS's free 100 GB/month of internet egress.

| Region | t4g.small / month | Coordinator stack | Relay stack | **Total / month** | Egress $/GB (after 100 GB free) | Total with 300 GB/month relayed |
|---|---|---|---|---|---|---|
| **Seoul** (`ap-northeast-2`) | $15.18 | $23.76 | $19.86 | **$43.62** | $0.126 | $68.82 |
| **Tokyo** (`ap-northeast-1`) | $15.77 | $24.44 | $20.49 | **$44.92** | $0.114 | $67.72 |
| Osaka (`ap-northeast-3`) | $15.91 | $24.58 | $20.63 | **$45.22** | $0.114 | $68.02 |
| **Singapore** (`ap-southeast-1`) | $15.48 | $24.15 | $20.19 | **$44.34** | $0.120 | $68.34 |
| Hong Kong (`ap-east-1`) | $16.94 | $25.80 | $21.73 | **$47.53** | $0.120 | $71.53 |
| Sydney (`ap-southeast-2`) | $15.48 | $24.15 | $20.19 | **$44.34** | $0.114 | $67.14 |
| Mumbai (`ap-south-1`) | $8.18 | $16.75 | $12.86 | **$29.61** | $0.109 | $51.47 |
| N. Virginia (`us-east-1`) | $12.26 | $20.61 | $16.85 | **$37.47** | $0.090 | $55.47 |
| Oregon (`us-west-2`) | $12.26 | $20.61 | $16.85 | **$37.47** | $0.090 | $55.47 |
| Frankfurt (`eu-central-1`) | $14.02 | $22.67 | $18.73 | **$41.40** | $0.090 | $59.40 |
| London (`eu-west-2`) | $13.72 | $22.33 | $18.42 | **$40.75** | $0.090 | $58.75 |

- **Coordinator only, no AWS relay** (a relay on a box you already have, e.g.
  `deploy/relay-container/`): the coordinator column, about **$21–26/month** in Asia-Pacific.
- **Coordinator on `t4g.medium`**: add one more t4g.small's price (e.g. +$15.18 in Seoul).
- **zeropoint gate on AWS** (optional): roughly one more relay stack, about $20/month plus its
  egress.
- **Choosing a region**: price differs by at most a few dollars across East Asia; pick the
  region closest to most nodes. Relayed traffic takes two trips through the relay, so relay
  latency matters more than coordinator latency.

## Line items

### Coordinator stack (`hyperspace.yaml`)

| Item | Quantity | Seoul | Notes |
|---|---|---|---|
| EC2 `t4g.small` (Linux, on-demand) | 730 h | $15.18 | $0.0208/h. CPU credits are `unlimited`: sustained load above baseline is billed extra (the stack alarms on it). |
| EBS gp3 root volume | 20 GB | $1.82 | $0.0912/GB-month |
| Public IPv4 (Elastic IP) | 730 h | $3.65 | $0.005/h in every region, in use or idle |
| KMS keys (release Ed25519 + ML-DSA-65) | 2 | $2.00 | $1/key-month; signing requests are a few cents a year |
| Secrets Manager (KEK) | 1 | $0.40 | |
| CloudWatch alarms | 2 | $0.20 | $0.10 each |
| S3 (backups, CloudTrail logs), SNS, SQS, EventBridge | — | ~$0.50 | Small: backups are kilobytes to megabytes, alerts are a few emails a day |
| EC2 Instance Connect Endpoint | 1 | $0 | No charge |
| CloudTrail | 1 trail | $0 | Free **if it is the account's only trail with management events**; see below |
| Internet egress (sign-in page, map sync) | a few GB | $0 | Inside the free 100 GB |
| **Total** | | **$23.76** | |

### Relay stack (`relay.yaml`)

| Item | Quantity | Seoul | Notes |
|---|---|---|---|
| EC2 `t4g.small` | 730 h | $15.18 | |
| EBS gp3 | 8 GB | $0.73 | |
| Public IPv4 | 730 h | $3.65 | |
| CloudWatch alarms | 3 | $0.30 | CPU, surplus credits, egress |
| Internet egress | see below | $0 – $$ | The only cost that scales with use |
| **Total (≤100 GB egress)** | | **$19.86** | |

### IAM alerts stack (`iam-alerts.yaml`, `us-east-1`)

EventBridge rules on AWS events and a daily schedule, an SNS topic, an SQS queue and one
CloudWatch alarm (the queue not being empty): about $0.10 a month.

## Data transfer: the variable part

- AWS gives **100 GB/month of internet egress free**, summed over all regions of the account.
  Traffic into AWS is free.
- Direct node-to-node traffic never touches AWS. Only **relayed** traffic does: each relayed
  byte enters the relay and leaves it once (billed once, as egress).
- The relay's **daily cap** (`RELAY_DAILY_CAP`, default `1GB`) bounds what it forwards: about
  30 GB/month, inside the free tier. At 10 GB/day (300 GB/month) the bill grows by 200 GB × the
  egress price: +$25.20 in Seoul, +$22.80 in Tokyo, +$24.00 in Singapore (the last column above).
- What the relay answers by itself (handshakes, refusals, echo) isn't counted by the cap but is
  billed; the `EgressAlarmBytesPerHour` alarm (default 2 GB/hour) catches abuse.
- Egress prices for the first 10 TB/month: Seoul $0.126, Tokyo/Osaka/Sydney $0.114,
  Singapore/Hong Kong $0.120, Mumbai $0.1093, US/EU regions $0.090 per GB.

## Things that can make it cost more

- **A second CloudTrail trail.** The stack creates a multi-region trail with management events.
  If the account already has one, this one's management events are billed at $2.00 per 100,000
  events. In a quiet, dedicated account that is cents; in a busy shared account it can be tens
  of dollars. Its S3 data events (backup bucket only) are $0.10 per 100,000 and negligible.
- **Unlimited CPU credits.** A relay under sustained load past the t4g.small baseline (20% of
  2 vCPUs) is billed for surplus credits; the alarm tells you. `t4g.medium` doubles the baseline
  and the price.
- **Retained resources after deletion.** Deleting the stacks keeps the backup bucket, trail
  bucket, KEK secret and (when you add one) the data volume by design; Elastic IPs allocated
  outside the stack keep costing $3.65/month each until released.
- **Free-tier credits**: new accounts may get credits that hide all of this for a while; budget
  for list prices.

## Saving money

- **Compute Savings Plan or 1-year Reserved Instances** on the two t4g.small instances: the
  instances are about two-thirds of the bill, and these discounts are substantial for steady
  24/7 use. Check the current rate in the console before committing.
- **Relay elsewhere**: a relay container on a server you already pay for removes the relay stack
  (~$20/month) entirely; keep the AWS relay only if you want a second, always-on path.
- **Keep the cap low** unless you need heavy relayed traffic; most node pairs connect directly.
- **Don't** shrink below `t4g.small` or drop the alarms, trail or KEK escrow to save a few
  dollars: they are what makes the coordinator's trust model hold (spec §3d).
