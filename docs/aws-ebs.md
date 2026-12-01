# The AWS login adapter (aws-ebs)

The adapter lets an operator session grow a cloud data volume and its filesystem without holding an AWS credential or
a shell key on the volume's host. It runs as its own user and holds both. The session asks for one fixed verb at a
time through a Unix socket, by the NAME the site config gives a volume or host.

Code: `adapt/aws_ebs.py` (the service), `common/ebs_verbs.py` (the verbs), `common/aws_sigv4.py` (request signing),
`tools/ebs.py` (the session's command). Example site config: `examples/aws-ebs/config.json`; example unit and
sysusers line: `examples/aws-ebs/i17-aws-ebs.service`, `i17-aws-ebs.sysusers.conf`, rendered for the default prefix (install-core does not install them: a
site that wants the adapter installs them on purpose). Host side: `examples/aws-ebs/host-gate.sh`. Tests: `tests/test_aws_ebs.py` (offline: fake AWS, fake ssh, fake signing helper).

## Verbs

| Verb           | What it does                                                                                    |
| -------------- | ----------------------------------------------------------------------------------------------- |
| `ebs_volumes`  | Lists the configured volumes and hosts. No AWS call.                                            |
| `ebs_describe` | Size, type, IOPS, throughput, state, zone and attachments of one volume.                        |
| `ebs_status`   | Recent modifications, the adapter's snapshots, open windows, and whether a grow is allowed now. |
| `ebs_snapshot` | One snapshot, tagged in the same call with the config's tags. At most one per `min_gap_s`.      |
| `ebs_grow`     | ModifyVolume with the size only. See the rules below.                                           |
| `host_df`      | The host's forced command `df <volume id>`: size, used, free and device bytes.                  |
| `host_resize`  | The host's forced command `resize <volume id> <GiB> <not-after>`, then `df`.                    |

Every write (`ebs_snapshot`, `ebs_grow`, `host_resize`) refuses, before anything changes:

- while the host clock is not known to be NTP-synchronised. Only `timedatectl show -p NTPSynchronized` answering
  `yes` counts: timedated reads the kernel's own state, which turns unsynchronised once the kernel's error estimate
  passes 16 seconds. No answer, or any other answer, refuses the write. (The adapter cannot ask the kernel itself:
  its unit blocks the clock system calls. A flag file's age says when the last sync was, not how far the clock has
  moved since, so none is used.)
- inside a configured window, less than `window_lead_s` before one starts, or less than two minutes after one ends
  (a margin for a clock a little fast).

The clock and window checks run when the request arrives and again as the LAST step before the write leaves: for an
AWS write after the session is fetched and the attempt is saved, immediately before the request is signed and sent;
for a host command under the ssh lock, immediately before ssh starts. That last check looks 60 seconds further ahead
than the lead, and the write must START within those 60 seconds or not at all. Both deadlines count from the one
time that check used, never from later, so the whole interval up to the deadline is one the check cleared:

- an AWS write opens its connection (DNS, TCP, TLS) first; unless that is done within 30 seconds of the last check,
  the request is not written (503, nothing sent, the attempt put back). A grow also checks its snapshot's age again
  then, once connected (409, nothing sent). Writing the request itself is bounded by the 30 second socket timeout,
  so it has left within 60 seconds;
- a host resize carries a not-after time, the last check's time plus 60 seconds. The gate's root step, after sudo,
  compares it with the host's clock as the last thing before it execs resize2fs and exits 123 when it is past (409,
  nothing ran). However long the ssh login, the session and sudo take, resize2fs never starts after that time.

`ebs_snapshot` also refuses while a modification of the volume is `modifying` or `optimizing`, and at most one per
`snapshot.min_gap_s`.

`ebs_grow` also refuses:

- a size above the volume's `max_gib`, or not larger than the current size (grow only);
- a volume whose type ties IOPS or throughput to the size (gp2, st1, sc1, and any type not gp3, io1 or io2), because
  a size-only grow changes its performance, unless the volume's config sets `allow_performance_change_with_size`;
- while a modification of the volume is `modifying` or `optimizing`, or within `min_gap_s` (at least six hours) of
  the last one or of the adapter's last attempt;
- when the config requires a recent snapshot (`snapshot.required_within_s`) and no snapshot with the config's tags
  started in that time. The snapshot's age is checked again at the last check before the send. The adapter reads
  the snapshot list page by page (500 per page, at most 20 pages); a volume with more snapshots carrying the
  config's tags is refused (502) rather than judged on part of the list.

It sends `VolumeId` and `Size` only, so type, IOPS and throughput stay as they are, and it reads the answer back: the
target size must be the asked size and the target type, IOPS and throughput must equal the current ones. Only then,
from EC2's own answer, does it save the grow record: the modification's start time, target size and original size.
EC2 gives a modification no id of its own; the adapter names one by its start time (`ebs_status` shows it as `id`).

`host_resize` runs only on evidence, all of it read at the time of the call:

- the newest modification of this volume is `optimizing` or `completed`, and the volume reports its target size;
- that modification is a grow: EC2 states its original size and the target is larger, at most `max_gib`; type,
  IOPS and throughput exactly as they were (a value EC2 gives on one side only does not count as unchanged);
- it is the modification this adapter started: the grow record names the same start time, target and original
  size. A modification made outside the adapter, or one the adapter only attempted (the request may never have
  reached EC2), is refused;
- the host's device already has the target size (the gate reports it from sysfs): otherwise the host does not see
  the new size yet and the answer is 409, with nothing run.

The adapter sends `resize <volume id> <target GiB> <not-after>` with the id and the target it just checked against
EC2. The gate resizes the device that carries that id's serial (below), so the adapter and the gate cannot mean two
different volumes, and it resizes to exactly the target (`resize2fs <device> <target>G`): a device that grew again
after the check (another grow made outside the adapter) is not followed past what was checked. The gate refuses a
target above its own cap.

After the resize, `df` runs again: the filesystem must have grown by at least half of the volume's growth (ext4's
tables for the new space take far less) and must not be larger than the target. resize2fs writes its messages to
stderr; the adapter reads both streams. If the filesystem did not grow and resize2fs said `Nothing to do!`, the
filesystem already has the target size (a retry after a resize that worked): the answer is 200 with `already`. Any
other result is 502 with what it saw.

### A grow the adapter has no record of (adopt)

If the grow record is lost (the state file was removed or rebuilt) while the volume is already at `max_gib`, no new grow
can make a record and `host_resize` would refuse for good. The way out is explicit: `host_resize` with
`adopt_modification` set to the modification's id from `ebs_status` (the command: `ebs resize <host> --yes
--adopt-modification <id>`). The adapter then accepts that one modification without its record when all of this holds
(the state file must still be readable and understood, as for every write: adopt replaces a lost record, not a broken
file): it is the newest modification of the volume, it is `completed`, its target is exactly `max_gib`, it passes every
other check above (a size-only grow with the original size stated, the volume at the target size, the host's device at
the target size), and the filesystem is smaller than the device. The journal line of the write carries
`adopt_modification`. Below the cap there is no adopt: grow again through the adapter. Adopting is the operator's
decision, not the session's routine.

## Rate limits and the state file

The adapter keeps, per volume, in its state file (`--state`):

- `snapshot` and `grow_attempt`: the time of the last attempt, saved BEFORE the AWS call (after the session is fetched
  and immediately before the last window check and the send). If the process stops between the call and the answer, the
  limit still counts. When EC2 answers 4xx (it refused the request, whatever the body says), or the last check stops the
  call, or the request did not start in time, the attempt is put back. If putting it back fails, the answer still
  carries EC2's code, with a note that the limit stays spent.
- `grow`: the record above, saved only AFTER ModifyVolume succeeded, from its answer. A later attempt never replaces
  it; only a later successful grow does.

Every save writes a temporary file, fsyncs it, renames it over the state file and fsyncs the directory, so the
record survives a power loss; a failed save removes its temporary file. A state file that exists but cannot be read
or parsed, or holds any value this version does not write (a string where a time belongs, NaN, an unknown key, a
malformed record), refuses every write (503) until someone fixes or removes the file. A missing file is a fresh
start (and loses the grow record: see adopt above).

## What IAM can and cannot restrict

Check against the Service Authorization Reference for Amazon EC2 before relying on any line here.

- `ec2:DescribeVolumes`, `ec2:DescribeVolumesModifications` and `ec2:DescribeSnapshots` support no resource-level
  permissions. They need `Resource: "*"` and show every volume and snapshot the account can see in the region.
- `ec2:ModifyVolume` can be limited to one volume ARN (`arn:aws:ec2:<region>:<account>:volume/<id>`). IAM has no
  condition key for the requested size, type, IOPS or throughput. The keys listed for the volume resource
  (`ec2:VolumeSize`, `ec2:VolumeType`, `ec2:VolumeIops`, `ec2:VolumeThroughput`) describe the volume, and the
  reference does not say they carry the request's target values. So IAM cannot express "size only", "larger only"
  or "at most N GiB". The adapter enforces those.
- `ec2:CreateSnapshot` checks two resources: the volume (limit it to the one ARN) and the new snapshot
  (`arn:aws:ec2:<region>::snapshot/*`, with conditions `ec2:ParentVolume` = the volume ARN and
  `aws:RequestTag/<key>` = the required tag).
- `ec2:CreateTags` can be limited to tagging at creation: condition `ec2:CreateAction` = `CreateSnapshot`.
- IAM cannot know about maintenance windows or a modification in progress (AWS itself refuses a second modification
  within about six hours).

A policy for one volume (placeholders in angle brackets):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ReadVolumesSnapshotsModifications",
      "Effect": "Allow",
      "Action": [
        "ec2:DescribeVolumes",
        "ec2:DescribeVolumesModifications",
        "ec2:DescribeSnapshots"
      ],
      "Resource": "*",
      "Condition": { "StringEquals": { "ec2:Region": "<region>" } }
    },
    {
      "Sid": "ModifyOneVolume",
      "Effect": "Allow",
      "Action": "ec2:ModifyVolume",
      "Resource": "arn:aws:ec2:<region>:<account>:volume/<volume id>"
    },
    {
      "Sid": "SnapshotOneVolume",
      "Effect": "Allow",
      "Action": "ec2:CreateSnapshot",
      "Resource": "arn:aws:ec2:<region>:<account>:volume/<volume id>"
    },
    {
      "Sid": "CreateTaggedSnapshotOfThatVolume",
      "Effect": "Allow",
      "Action": "ec2:CreateSnapshot",
      "Resource": "arn:aws:ec2:<region>::snapshot/*",
      "Condition": {
        "ArnEquals": {
          "ec2:ParentVolume": "arn:aws:ec2:<region>:<account>:volume/<volume id>"
        },
        "StringEquals": { "aws:RequestTag/<tag key>": "<tag value>" }
      }
    },
    {
      "Sid": "TagOnlyAtSnapshotCreation",
      "Effect": "Allow",
      "Action": "ec2:CreateTags",
      "Resource": "arn:aws:ec2:<region>::snapshot/*",
      "Condition": {
        "StringEquals": {
          "ec2:CreateAction": "CreateSnapshot",
          "aws:RequestTag/<tag key>": "<tag value>"
        }
      }
    }
  ]
}
```

## Identity

IAM Roles Anywhere. The adapter runs the AWS signing helper's `credential-process` with:

- the certificate named in the config (public, root-owned);
- the private key from `$CREDENTIALS_DIRECTORY` (systemd `LoadCredentialEncrypted=`), never a file the session can
  read. With `tpm_key: true` the key is a TSS2 blob created in the host's TPM: a copy is useless elsewhere.

Give the adapter its own certificate subject (for example `CN=<host>-ebs`) and trust only that subject in the role's
trust policy. Then a certificate for another purpose on the same host cannot assume this role, and this one cannot
assume the others. Sessions last `session_seconds` (at most 3600) and stay in memory only.

## Hosts

Each volume with a host names it (`volumes[].host`), and every listed host belongs to exactly one volume. For each
host the adapter holds one SSH key. Its authorized_keys line on the host:

```
restrict,from="<the address the adapter connects from>",command="/usr/local/sbin/ebs-ops-gate" ssh-ed25519 AAAA... ebs-ops
```

`restrict` turns off port, agent and X11 forwarding, the pty and `~/.ssh/rc`. The adapter checks the host key
against the config's `known_hosts` (strict, no first-use trust).

The adapter sends one of two strings, both naming the volume tied to the host: `df <volume id>` and
`resize <volume id> <GiB> <not-after>`. The gate (`examples/aws-ebs/host-gate.sh`) knows its own volume id and cap
and accepts exactly those strings for it (`<GiB>` a whole number from 1 to the cap, `<not-after>` a Unix time);
anything else, a request for another volume or a size above the cap included, exits 126. So a gate left in place
from another volume never acts for the adapter's volume.

The gate has one setting for the volume, its id; the device path is derived from it, so there is no second setting
that can be left pointing at another volume. On Nitro instances an EBS volume `vol-0abc...` appears as
`/dev/disk/by-id/nvme-Amazon_Elastic_Block_Store_vol0abc...` (udev names the link from the NVMe serial). Before
either command the gate checks that the device behind that link reports the volume's own serial
(`/sys/class/block/<device>/device/serial` = `vol0abc...`) and that the filesystem mounted at the data path is ext4
on exactly that device (same major:minor); otherwise it exits 125 and runs nothing (the adapter answers 409). `df`
prints `df -B1` of the mount and then `device-bytes <n>`, the device's size from sysfs. `resize` needs root: the
gate runs itself through sudo with the two values, `<GiB> <not-after>` (its root step). As root it checks them, the
serial and the mount again, then reads the clock as the last thing before it execs `resize2fs <serial path> <GiB>G`
(exit 123 when past the not-after time), so resize2fs opens whatever device carries this volume's serial at that
moment and grows it to the asked size only. The root step runs only as root with exactly two valid values; the host
user gets one sudoers line, for the gate itself (no regular expression, so any sudo version):

```
ebs-ops ALL=(root) NOPASSWD: /usr/local/sbin/ebs-ops-gate
```

## Door and callers

One Unix socket. The adapter reads the caller's uid from the kernel (SO_PEERCRED) and serves only `caller_uids`. The uid
is checked when the connection is accepted, before a thread starts or a byte is read: any other uid gets a fixed 403 and
the connection is closed. Allowed callers get at most eight open requests at once (one more gets 503). A read or write
that stalls for 30 seconds drops the connection, and the whole request (headers and body) must arrive within 30 seconds
however slowly it trickles in. The accept loop never waits on the journal: it answers first and queues its refusal line,
which a thread of its own writes out; when that queue is full a line is dropped and the count rides on the next line.
That thread ends with the server (and with a failed bind). No lock is held while a journal line is written, so a stalled
journal stops only the thread writing to it. No job class can be granted this route: the gate has no builder for it. A
site that wants a job to grow volumes adds a gateway route on purpose, with its own review.

Errors from EC2 reach the caller and the journal as the AWS error code and HTTP status only (for example
`aws: IncorrectModificationState (HTTP 400)`). The message text never leaves the EC2 client: it is upstream text and
can echo request details.

The session's command `tools/ebs.py` uses `--socket`, else `AWS_EBS_SOCKET`, else the one socket matching
`/run/*-aws-ebs/agent.sock` (the shipped unit's door); with none or several it asks for `--socket`. It waits up to 40
minutes for an answer, longer than the adapter's longest write (a 30 minute resize plus its reads), so it never calls
a write failed while the adapter is still working on it.

## Site config

`examples/aws-ebs/config.json` shows every key. The loader refuses unknown keys (a host's former `device` and
`commands` included), an ARN of another account or region, a session longer than one hour, a `min_gap_s` under six
hours, a volume or host listed twice, a volume whose host is not listed, a host that no volume names, and a value of
the wrong type. The one optional key is a volume's `allow_performance_change_with_size` (false when absent).

## Limits

- The adapter checks windows by the clock (refusing writes while it is not known to be synchronised). It does not
  look inside the host to see whether a copy job is running.
- IAM limits the AWS side as above; everything else rests on the adapter's checks and on the service user being the
  only reader of the sealed key. Root on the adapter's host can use the key.
- The session lives in the adapter's memory. The unit sets `LimitCORE=0` and the process sets itself non-dumpable
  (`PR_SET_DUMPABLE` 0) at start, so a crash writes no core file and another process of the same user cannot read
  its memory.
- A snapshot counts as recent from the time it STARTED; a `pending` snapshot satisfies the grow's rule and can still
  fail later. Check it with `ebs_status` before the grow when that matters.
- An ssh command that times out on the adapter's side may still be running on the host.
- The gate's serial path is kept by udev. Right after a detach, until udev removes the old link, the path can still
  name the old kernel device; the gate's serial and mount checks run first, and an attach change in that instant is
  itself an administrator's act on the host or the AWS account.
- The host resize's not-after time is checked by the host's clock. A host clock that is behind lets a resize start
  up to that much later; keep the host NTP-synchronised too.
- A grow cannot be undone. AWS does not shrink a volume.
