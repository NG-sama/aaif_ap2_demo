# Synthetic agent payments

Written by `evals/risk_data.py`. Do not edit it by hand. Amounts are sandbox US dollars.

**All of it is invented**, by the author who also writes the detector. The share of fraud, the patterns
and the delays are choices, not observations. A result on this data shows how a method behaves here. It
says nothing about fraud in real payments.

65,564 payments by 1,200 agents in 150 days, seed `20261225`.
691 are fraud (1.05% of payments, 1.25% of value).
Every payment is inside the cap and the budget of its mandate, so no hard limit stops any of them.

| Pattern | Incidents | Payments | What it looks like |
| --- | ---: | ---: | --- |
| split | 60 | 267 | one purchase cut into 3 to 6 parts, each at or below the approval threshold |
| gift cards | 60 | 270 | 3 to 6 gift cards of one value |
| inflated price | 50 | 50 | a known shop, at 1.4 to 2.5 times a usual price |
| new shop | 58 | 58 | one larger payment to a shop the user never used |
| quiet | 46 | 46 | drawn from the same distribution as the user's own purchases |

Good payments overlap with these on purpose: some users buy presents in bursts, try new shops, pay the
same subscription price every week, or buy gift cards. The `quiet` pattern cannot be told apart at all.

## Reports arrive late

The operator learns about fraud only when the user reports it. One report covers one incident.

| Days after the payment | Fraud payments reported by then |
| ---: | ---: |
| 1 | 1% |
| 7 | 34% |
| 14 | 62% |
| 30 | 85% |
| 60 | 90% |

The median delay is 9 days. 9% of the fraud is never reported.
52 good payments are reported by mistake. A model trained on last week would learn that
last week's fraud was good.
