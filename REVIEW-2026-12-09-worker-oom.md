# Review input: radar-worker out of memory, 2026-12-09

On 2026-12-09 the host dcvmcp01 swapped at 40 to 55 MB/s for about nine hours. The cause
was `radar-worker`: the matching of the site `fra-all` needed more memory than the
container was allowed, the kernel killed the worker, and the killed job was queued again
every five minutes.

That day was the worst, not the first. The kernel log shows the worker killed for lack of
memory on every day since 2026-12-01, the day of `fra-all`'s first matching: 308 times in
nine days. Nobody noticed until the host slowed down.

The limit has been raised from 2 GiB to 6 GiB, which ends the kills and buys time. The
code still has the properties that caused them; they are the findings below.

Times are UTC. The host's clock and the kernel log are one hour ahead (CET).

## What happened

Kills of the worker per day, from the kernel log (days in the host's local time):

| 12-01 | 12-02 | 12-03 | 12-04 | 12-05 | 12-06 | 12-07 | 12-08 | 12-09 |
|---|---|---|---|---|---|---|---|---|
| 22 | 43 | 52 | 31 | 20 | 9 | 19 | 31 | 81 |

Each kill came at 2 GiB RAM plus 2 GiB swap, so each was preceded by minutes of swapping.
Which site the matching was at on the days before 12-09 was not looked at; `fra-all`, the
largest by far since 12-01, is the likely one.

| When | What |
|---|---|
| 2026-12-01 | First matching of `fra-all`: 412,288 findings. The kills begin the same day. |
| 2026-12-08 | 12,305 new findings on `fra-all` (Microsoft 7,574, Mozilla 3,274, Adobe 1,463): the monthly patch day. |
| 2026-12-09 00:50 | The hourly CVE List V5 run brings Chrome records that Google published or updated that night. |
| 01:02 | First kill of the night: `Memory cgroup out of memory: Killed process … (bgk-vuln-radar)`. Kills follow about every six minutes. |
| 01:52 to 02:09 | One matching of all sites gets through. `fra-all` takes 650 s (`mur-all` with 323,885 findings: 173 s) and writes 42,934 new Chrome findings. |
| 02:14 to 09:48 | Kills about every six minutes again, 81 on that day. `docker inspect` shows 140 restarts at 09:55, which fits the kills since the containers were created on 2026-12-05. |
| after 10:00 | `mem_limit` raised to 6 GiB: in `docker-compose.yml` in the repository and on the host, and with `docker update` on the running container. |
| 10:56 | A matching runs through to the last site (`veeam`, 10:56:41) for the first time since 02:09; `mur-all` with 330,385 findings takes 90 s. |

The log lines seen for the 10:56 run start at `hal-all` (10:54:28), the site after
`fra-all`. That the run got that far means `fra-all` did not kill the worker. Two later
runs show its own line, with 451,259 findings.

## Why the worker ran out of memory

The matching holds one site in memory at once (finding 2), and the largest site sets the
worker's need.

Measured after the limit was raised, with no swap in use. The highest memory of the worker
while each site was matched, over two runs:

| Site | Open findings | Peak, MiB | MiB per 1,000 findings |
|---|---|---|---|
| `fra-all` | 451,259 | 4,009 and 3,937 | 8.9 |
| `mur-all` | 330,385 | 2,829 | 8.6 |
| `hal-all` | 169,783 | 1,932 | (11.4) |
| `bga-client` | 118,351 | 1,760 | (14.9) |
| `bgkittest` | 98,826 | 1,709 and 1,710 | (17.3) |
| the small sites | below 60,000 | 1,287 to 1,352 | |

- The two largest sites need the same per finding, about 9 kB. At that rate 6 GiB is
  reached at about 690,000 findings on one site; `fra-all` gained 55,000 in two days.
- The container's own `memory.peak` agrees: 4,239,683,584 bytes, 3.95 GiB.
- Between sites the process keeps about 1.3 GiB, probably memory of a large site that is
  not handed back (a single reading on a freshly started worker showed 0.6 GiB). The
  figures of the smaller sites sit on that floor, which is why their rates are in brackets.
- No sign of a leak: the second run's readings repeat the first's.

The container had `mem_limit: 2g` and no `memswap_limit`. Docker then allows the same
amount again as swap: 4 GiB together, just above what `fra-all` needs. So the worker was
not killed at 2 GiB; it swapped for minutes, and then either got through or was killed.
That swapping was what the host showed.

## Why fra-all grew that night

Google published or updated 502 Chrome CVE records between the feed runs of 00:50 and
02:50. `fra-all` has 91 Chrome entries in 62 versions, and each record applies to most of
them:

| CVEs | Applies to | Findings |
|---|---|---|
| 273, all with the fix 159.0.8154.58 | all 91 entries below that build | 24,843 |
| 229, confirmed by InsightVM's detections | 79 entries | 18,091 |

The matching did what the records say. The sample checked was correct (Chrome
158.0.8127.108 against the fix 159.0.8154.58), the feed runs were ordinary hourly deltas,
and the normaliser was current and not re-reading records. Whether 273 CVEs for one Chrome
release is right is a question about Google's records; it was not checked against the
release notes.

78 of the 91 entries are old builds (versions 96 and 105 among them) and carry every 2026
Chrome CVE. Every new Chrome CVE now costs this site up to 91 findings.

## Findings for the review

### 1. A job that kills the worker is queued again without limit

`recover_stalled_jobs()` in [worker/app.py](backend/src/bgk_vuln_radar/worker/app.py#L331-L357)
puts every job of a dead worker back in the queue. `RETRY` (three attempts) does not apply:
it counts exceptions, and a kill raises none.

Seen in the log: job 46858 (`radar.match`) requeued at 09:28, 09:35 and 09:40, then failed
with "the same job is already waiting" and replaced by 46888, then by 46898.

Proposal: give up after a few requeues of the same job and log it at error level. This
alone does not end such a loop, because every normalisation queues a new matching; it has
to come with finding 6, so that somebody notices.

The count to go by exists: `job.attempts`. Checked in Procrastinate 3.10.0, the version in
`backend/uv.lock`, which the image installs with `uv sync --locked`:
`procrastinate_retry_job_v2` (called by `job_manager.retry_job()`) sets
`attempts = attempts + 1`, and the stalled-jobs query returns `attempts` with each job.
It also counts the retries after an exception, so a cap on it covers both.

Confirmed on the host: the worker runs Procrastinate 3.10.0, and job 46858 stands at
`attempts = 8`, status `failed`.

### 2. The matching's memory grows with the site, and never shrinks

`match_site()` in [matching/engine.py](backend/src/bgk_vuln_radar/matching/engine.py#L1146-L1195)
builds, for the whole site at once:

- every affected-product row for the site's lookup keys (`_statements()`),
- every candidate match with up to ten evidence entries, before the filters (`_evaluate()`),
- every finding row the site ever had, resolved ones and their evidence included
  ([`_write()`, line 1018](backend/src/bgk_vuln_radar/matching/engine.py#L1018-L1021)),
- the changed rows, copied twice more before the upsert
  ([line 1117](backend/src/bgk_vuln_radar/matching/engine.py#L1117-L1119)).

Resolved findings stay in the table, so the third item only grows. `bgkittest` already has
73,685 resolved rows among 172,511.

Proposals, cheapest first:

- Do not load the evidence of resolved findings; `_write()` needs their keys and status only.
- Upsert `changed` in chunks instead of building `full` for all rows.
- Match a site's software in batches (evaluate, filter and write per batch, then one pass
  that resolves what no batch matched). This is the lasting fix and needs tests for the
  news rules, which today see the whole site at once.

### 3. One job matches all sites, in the order of their slugs

The `match` task in [worker/app.py](backend/src/bgk_vuln_radar/worker/app.py#L175-L200)
catches an exception per site, so one broken site does not stop the others. A kill is not
an exception: the nine sites after `fra-all` had no matching from 02:09 until the limit was
raised, while the five before it were matched again every six minutes.

Proposal: one job per site. The `match` lock already keeps them from overlapping, and a
site that kills the worker then delays the others instead of starving them.

### 4. Other jobs die with the matching

The worker runs two jobs at a time in one process (`--concurrency`, default 2, in
[cli.py](backend/src/bgk_vuln_radar/cli.py#L383)). A normalisation or the Rapid7 import
that ran next to the matching was killed with it, and their memory counts against the same
limit.

To check: that the Rapid7 import of 2026-12-09 (05:00 local time) finished.

### 5. Memory limits without a swap limit

`worker` now has `memswap_limit` equal to `mem_limit`
([docker-compose.yml](docker-compose.yml#L242-L243)). `db` (4g), `api` (1g),
`worker-egress` (2g), `migrate` and `proxy` still have `mem_limit` alone, so each may use
its limit again as swap before it is killed.

Proposal: set `memswap_limit` to the value of `mem_limit` on every service. A container
that outgrows its limit should fail at once, where it is seen, and not slow the host down.

### 6. Nothing reported it

The worker was killed 308 times on nine days before anybody looked, and the reason
somebody looked was the host's swapping. On the days before 2026-12-09 matchings still got
through between the kills (`fra-all` has findings first seen on most of those days), which
is probably why nothing looked wrong in the UI.

Proposals:

- `check_source_health()` already logs unhealthy feeds every quarter of an hour. The same
  for a site whose `site_match.matched_at` is older than a few hours although matchings
  were queued.
- The host has a Checkmk agent: a check on the containers' restart counts, or on
  "Killed process" in the kernel log.

### 7. Three browsers make 90 % of the largest site's findings

Open findings of `fra-all` by product, 2026-12-09:

| Product | Entries | Findings | Per entry |
|---|---|---|---|
| Google Chrome | 93 | 192,137 | 2,066 |
| Microsoft Edge | 68 | 181,244 | 2,665 |
| Mozilla Firefox | 26 | 32,744 | 1,259 |
| everything else | | about 45,000 | |

406,125 of 451,259 findings, and with them 90 % of the memory the matching needs, come
from 187 software entries. Two things multiply: an outdated browser is affected by every
CVE since its build, and each version, platform and exposure on the site is an entry of
its own that gets all of them. One update of a browser resolves thousands of findings.

This is a decision about what the radar should say, not a defect. Two ways, which can be
combined:

- **The window that Windows already has.** `_out_of_window()` in `matching/engine.py`
  lets Windows CVEs count for 60 days and leaves older ones to InsightVM, for the same
  reason ("each one would bring several thousand findings"). Browsers fit that reasoning.
  New CVEs would still be multiplied by the entries. For the memory to drop too, the
  window has to apply before the evidence is built: today `match_site()` builds every
  candidate match first and filters afterwards.
- **One finding per product and CVE on a site**, naming the affected versions, instead of
  one per software entry. This removes the multiplication by entries; it changes the
  finding's key, and with it triage and team ownership, so it is the larger change.

What each would leave of the browsers' findings on `fra-all`, counted on 2026-12-09:

| Product | Findings today | With the 60-day window | One per product and CVE |
|---|---|---|---|
| Chrome | 192,137 | 93,081 | 6,303 |
| Edge | 181,244 | 59,428 | 4,828 |
| Firefox | 32,744 | 13,240 | 2,649 |
| the three | 406,125 | 165,749 | 13,780 |
| the site, with the other 45,000 | 451,259 | about 211,000 | about 59,000 |
| memory at 9 kB per finding (estimate) | 3.9 GiB | about 1.9 GiB | about 0.5 GiB |

The window alone halves the site and leaves it at the old limit: at least 1,000 Chrome
CVEs were published in the last 60 days (93,081 findings on 93 entries), and each still
lands on most entries. The
multiplication by entries is the larger factor: a Chrome CVE makes 30 findings on this
site on average, an Edge CVE 38, a Firefox CVE 12.

Neither replaces findings 1 to 3: another site or another product can grow the same way.

### 8. Questions about the data, not defects as far as known

- **42,934 findings counted as news.** None of the Chrome findings is a baseline finding;
  they are P2 (5,941), P3 (10,023) and P4 (26,970), so no P1 mail went out. Whether a batch
  of this size belongs in a digest as news was not looked at.
- **One Chrome entry does not fit.** The entry with version 152.0.7977.76 got the 229
  confirmed CVEs and not the 273 fixed in 159.0.8154.58, although 152 is below 159. Not
  explained; it may be a detail of the matching worth a test.
- **78 entries of old Chrome builds on one site.** If these installations are gone or can
  be updated, `fra-all` loses a large part of its findings.

## Changed so far

| What | Where | By |
|---|---|---|
| `mem_limit: 6g`, `memswap_limit: 6g` for `worker` | `docker-compose.yml` | operator, 2026-12-09 |
| The same in the host's `docker-compose.yml` and on the running container (`docker update`) | dcvmcp01 | operator, 2026-12-09 |
| Troubleshooting entry and "A worker that runs out of memory" | `DEPLOYMENT.md` | this session |

No code was changed.

## Built in answer to the findings, 2026-12-09

Since the review, findings 1 to 8 were worked on. Findings 1 to 6 change nothing in what the
radar says; finding 7 does, by the operator's decision, and finding 8 changed how the mails
list a product. Not deployed yet. The description for the host is DEPLOYMENT.md, steps 32
to 34.

| Finding | What was built | Where | How it was checked |
|---|---|---|---|
| 1. requeued without limit | A job whose worker died is put back twice (a site's matching) or five times (other jobs), then marked failed with `job.abandoned` in the log. | `recover_stalled_jobs` in `worker/app.py` | `test_a_matching_that_kills_its_worker_each_time_is_given_up`, `test_the_jobs_that_died_beside_it_get_more_tries` |
| 2. memory grows with the site | A site is matched a batch of its software at a time, each batch committed by itself; nothing of a site is kept after it. `match.finished` logs `batches` and `peak_mib`. | `matching/engine.py`, `core/memory.py` | A synthetic site with 525,000 findings (the review's browser entries among 3,187): 2.9 GiB at the peak before, 195 MiB now, both in 33 s; 246 MiB for the whole worker when run as a job. All tests that run a matching pass with the site in one batch and with a batch per entry; `test_a_matching_stopped_midway_is_finished_by_the_next`. |
| 3. one job for all sites | A job per site. A site that fails is retried behind the sites that wait, with a lower priority: Procrastinate does not let a job pass an earlier one of the same lock that waits for its retry. | `match`, `RetryBehind`, `defer_match` in `worker/app.py` | `test_a_site_whose_matching_fails_lets_the_others_pass` (a worker on the test database; it fails without the lower priority), `test_the_matching_of_all_sites_is_a_job_per_site` |
| 4. other jobs die with the matching | Not changed: the jobs still share one process and one limit. With a bounded matching the kill itself is unlikely, and the jobs beside it get five tries. | `docs/development/known_gaps.md` | |
| 5. no swap limit | `memswap_limit` equal to `mem_limit` on every service. | `docker-compose.yml` | The smoke run compares the two for every container; a process that outgrew the 1 GiB of `api` there was ended at once, at 918 MiB. |
| 6. nothing reported it | The worker logs `match.overdue` every quarter of an hour for a site that waits six hours. `bgk-vuln-radar health` answers a monitoring system. A local check for the Checkmk agent reports the containers, the kills for lack of memory, the feeds and the matching. | `matching/health.py`, `cli.py`, `scripts/checkmk-radar.sh` | `integration/test_matching_health.py`; the script against a development stack with a stopped container and a real kill. It has not run under a Checkmk agent. |
| 7. three browsers | Decided 2026-12-09: the 60-day window, as for Windows, for Chrome, Edge, Firefox and Firefox ESR. A CVE older than 60 days, and not new in KEV, makes no finding on a browser; existing ones resolve with the reason, without news. One finding per product and CVE was not built. | `matching/browsers.py`, `_out_of_window` in `matching/engine.py`; DEPLOYMENT.md, step 33 | `test_a_browsers_cves_count_for_60_days`, `unit/test_browsers.py`. On the synthetic site the first matching resolved 359,475 of 477,742 findings (its CVEs are spread over two years), in 39 s. |
| 8. questions about the data | **The Chrome entry that did not fit is explained; nothing is missed.** The Rapid7 import of 2026-12-09 (04:11 UTC) found that installation on `fra-all` updated from 152.0.7977.76 to 158.0.8127.109. The entry kept its row: the 273 CVEs fixed in 159.0.8154.58 still apply and stay open under the new version, and the 1,908 that 158 fixes were resolved as "updated to 158.0.8127.109"; a resolved finding keeps the version it was found on, which is why the old version showed without the 273. **The 42,934 news of one night:** the digest stays bounded (50 software entries per priority, 5 CVEs each, the rest counted). Decided 2026-12-09: the mails name a product once where the same update settles several of its software entries, with their number and their versions', each CVE once; the radar's page still lists each entry. **The 78 old Chrome builds** are the site's to update. | `by_product` in `notify/report.py`, `notify/templates/`; DEPLOYMENT.md, step 34 | Queried on the host, 2026-12-09: none of the 220 Chrome entries below 159.0.8154.58, on all sites, lacks any of the 273 CVEs. The mails: `test_the_software_entries_of_one_product_are_one_entry` and the three tests after it; a digest of the synthetic site's newest CVEs has 102 entries instead of 286 (Chrome's 93, Edge's 68 and Firefox's 26 are one each). |

The Rapid7 import of 2026-12-09 (finding 4) did reach `fra-all`: it replaced a software
entry's version there at 04:11 UTC. That the whole run ended well shows on the admin page
**Rapid7 import**. Still to check on the host: after a week with the new worker, the
`peak_mib` of the real sites before the limit of 6 GiB is lowered.

## How the figures were measured

Three figures were estimates at first and were measured on the host afterwards; the
results are in the sections above. The commands, to repeat them:

**The number of kills** per day, in the host's local time:

```sh
sudo journalctl -k --since 2026-12-01 -o short-iso \
  | grep 'Killed process .*bgk-vuln-radar' | cut -c1-10 | sort | uniq -c
```

**The worker's memory per site.** Queue a matching of all sites and sample the worker's
memory for ten minutes (run it in the directory of `docker-compose.yml`):

```sh
cg=/sys/fs/cgroup/system.slice/docker-$(docker inspect -f '{{.Id}}' radar-worker).scope
docker compose exec worker bgk-vuln-radar match all 2>/dev/null | tail -1
for i in $(seq 300); do
  printf '%s %s\n' "$(date -u +%FT%T)" "$(awk '$1=="anon"{print int($2/1048576)}' "$cg/memory.stat")"
  sleep 2
done > ~/worker-mem.log
cat "$cg/memory.peak"            # bytes: the highest since the container started
```

Then the highest reading up to each `match.finished` line, since the one before it:

```sh
docker logs --since 12m radar-worker 2>&1 | grep match.finished | python3 -c '
import json, sys
mem = [l.split() for l in open(sys.argv[1])]
prev = ""
for line in sys.stdin:
    e = json.loads(line[line.index("{"):])
    t = e["timestamp"][:19]
    peak = max((int(m) for ts, m in mem if prev < ts <= t), default=None)
    if peak is not None:
        print(str(e["software"]).rjust(6), "software", str(e["findings"]).rjust(7), "findings", peak, "MiB")
    prev = t
' ~/worker-mem.log
```

A normalisation that runs in the same minutes adds to a reading. A lasting way, as a code
change: log each site's peak in `match.finished`; then every run measures it, and the
limit can be set from the log.

**The installed Procrastinate version, and `attempts` in practice** (finding 1). Job 46858
was queued again several times that morning and then marked failed, so its row shows the
count:

```sh
docker exec radar-worker python -c "from importlib.metadata import version; print(version('procrastinate'))"
docker compose exec -T db sh -c 'PGPASSWORD="$(cat /run/secrets/db_owner_password)" psql -h 127.0.0.1 -U radar_owner -d radar' <<'SQL'
SELECT id, task_name, status, attempts FROM procrastinate_jobs WHERE id IN (46858, 46888, 46898);
SQL
```

## How it was found

On the host, in this order:

```sh
vmstat 1                                   # si/so: is it swapping now?
awk '/^Name:/{n=$2} /^Pid:/{p=$2} /^VmSwap:/{if($2>0) printf "%9d kB  %7s  %s\n",$2,p,n}' \
  /proc/[0-9]*/status 2>/dev/null | sort -rn | head -15       # who holds the swap
pidstat -r 1                               # majflt/s: who is swapping
sudo journalctl -k --since today | grep -iE 'oom-kill|Killed process'
docker inspect -f '{{.Name}} restarts={{.RestartCount}}' radar-worker
docker stats --no-stream
docker logs --since 30m radar-worker 2>&1 | grep -E 'job.stalled|match.finished'
```

The last `match.finished` before the gap names the site before the failing one; the query
in [DEPLOYMENT.md](DEPLOYMENT.md#a-worker-that-runs-out-of-memory) shows each site's last
matching and size.
