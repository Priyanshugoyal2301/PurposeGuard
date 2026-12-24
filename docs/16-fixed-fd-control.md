# Preregistered Linux file-descriptor control

**Protocol, not a result.** Baseline: `4f5aafc341f87c80a34504efb4e88bfc62cb1fd3`. Freeze this file before running the control. The question is narrow: does a single non-root child with an open-file limit of eight get one expected refusal and then recover a slot when it closes one file? The earlier [guest file-size trial](../checkpoints/PG-VM-0008.md) tested a different limit.

### Fixed setup

- Ordinary Linux development only. Use one reviewed, fixed CPython child and one small, self-authored fixture. No caller-provided command, path, environment, fixture or limit. Do not start a VM, contact a network service, mount host files, read user data, or test any external application.
- The parent creates a new owner-only directory beneath a checked local `/tmp`. The fixture is a new regular file owned by the operator, mode `0400` with one link, containing exactly nine bytes: ASCII `PG-FD-v1` followed by LF; the parent captures its bytes and initial metadata before launching the child. Use a dedicated bounded result capture. Nothing outside the scratch directory is a test target.
- Start the fixed child with `-I -S -B`, an empty environment and no inherited descriptors except 0, 1 and 2, which stay reserved and are individually checked with `fstat`. Interpreter startup/library reads are not workload observations. Parent deadline: five seconds; parse at most 1,024 bytes of child output, rejecting overflow rather than truncating and accepting.
- In the child only, request and read back matching soft **and** hard limits: open files 8, CPU 2 seconds, address space 134,217,728 bytes, regular file size 4,096 bytes. Do not raise an inherited bound to make the control pass. A lower inherited limit, unsupported platform, root identity, inability to verify a bound or unexpected descriptor layout means `not_ready`. No retries to reach a desired result.

### Predicted sequence

| Stage | Required observation |
| --- | --- |
| Fill | Open the **same** fixed fixture read-only five times, keeping all five handles live. With 0–2 occupied and no other descriptor, the assigned numbers are 3, 4, 5, 6 and 7, in that order. No directory scan, unbounded loop or extra workload file. |
| Refusal | Attempt exactly one more read-only open of that fixture. Only `EMFILE` (this process's descriptor limit) counts. Success, another errno, early refusal or missing evidence does not. |
| Recovery | Close descriptor 7 and no other held descriptor. Make one new read-only open of the same fixture and require descriptor 7 back. Read up to ten bytes from this descriptor and require exactly the nine fixture bytes, with no trailing byte. An error message alone, without the recovery operation, is insufficient. |
| Cleanup | Close every remaining trial descriptor, including the recovered one. Check that `fstat` on each of 3–7 now returns `EBADF`. On an unexpected branch, close handles already obtained. From outside the child, verify that the original fixture is the same regular file with one link, the expected size and exactly the original bytes. Confirm private scratch is absent after cleanup. |

Do not compare access time: a legitimate read can change it. Compare device, inode, mode, link count, size, modification time and status-change time (nanosecond fields) as well as the exact bytes; a matching filename is insufficient. Do not publish file paths, descriptors from other processes, raw logs or unreviewed machine state.

### Acceptance and interpretation

Record `negative_control_observed_for_review` only for a completed child with the exact limit readbacks, five successes, one expected refusal, one successful slot recovery, verified fixture and confirmed cleanup. Unsupported or failed prerequisites, timeouts, nonzero exit, malformed/oversize/ambiguous child output, unexpected operations, fixture discrepancy or cleanup uncertainty are `not_ready`, never success. Validate closed, typed evidence and consistency before reporting observations; do not infer missing fields.

For the positive receipt, require `control=fixed_readonly_fd_limit`, `reason=expected_denial_observed`, and these `fixed_child` fields: `outcome=expected_emfile_and_recovery`, the four exact `effective_rlimits` readbacks (`open_files`, `cpu_seconds`, `address_space_bytes`, `file_size_bytes`), `parent_fixture_verified=true`, and `cleanup=scratch_path_absent`. The outcome summarizes the fixed child’s checks; it is not an independent kernel event log. Return no execution, identity or isolation authority: `launch_authorized`, `source_authenticated` and `guest_isolation_verified` are always false.

A positive receipt is one process-local observation using one reviewed file on ordinary Linux. It establishes neither a VM-wide quota nor enforcement of the CPU, memory, time or output bounds. No evidence of network isolation, source authenticity, freshness, run binding, general containment, or arbitrary software safety follows. Future guest work needs separate approval, fresh checks and [the guest qualification protocol](15-lab-qualification-protocol.md). No guest run or observed outcome is recorded here.
