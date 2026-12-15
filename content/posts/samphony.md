---
title: "SAMphony of the Forgotten Hives"
date: 2026-12-14
description: "From reg save to raw disk to a confused deputy in NLS: dumping the hives EDRs forgot about."
image: /images/samphony/sc.png
---

## Introduction

Dumping SAM, SECURITY, and SYSTEM is important in every engagement. Dumping LSASS is more valuable because it contains live credentials, but it's complicated: EDRs watch it closely, and protections like PPL and VBS often force you to hunt LSASS from the kernel or use PPL flaws, as [itm4n](https://itm4n.github.io/ghost-in-the-ppl-part-2/) already documented in his blog...

Today I'll talk about hives: SAM, SECURITY, SYSTEM. I'll share some experiences with top EDRs (no names, I'll let you guess ^^), and I'll give you a little Christmas gift at the end...

I split the blog into three parts.


## 1/ Registry Operations

This is basically one of the first things we learn about SAM, SYSTEM, and SECURITY: they're registry keys, so extracting them is just a `reg save`:

```bat
reg save HKLM\SAM SAM.hive
reg save HKLM\SECURITY SECURITY.hive
reg save HKLM\SYSTEM SYSTEM.hive
```

But when you face an EDR in a real engagement (red team, AD pentest), you know that using this is basically shooting yourself in the foot.

I won't show you IDA screenshots of an EDR driver to prove how hungry it is for kernel callbacks (`CmRegisterCallbackEx`) triggered by your `RegSaveKeyEx`/`RegOpenKeyEx` calls, plus the file write of the saved hive. Trust me bro ;)

There's also userland hooking on the ntdll functions behind them (`NtOpenKey`, `NtSaveKeyEx`, etc.).

And ETW: `Microsoft-Windows-Kernel-Registry` for registry operations, and `Microsoft-Windows-Threat-Intelligence` for the kernel telemetry EDRs love. All of them consume ETW nowadays.

Some regex on command-line arguments (4688/EDR process creation) also works to detect `reg save`.

Well, this will be blocked directly. There are obfuscation techniques that can bypass it, but I can't guarantee you'll do it without a high or critical alert.

There's also our goat Aurelien Chalot (@Defte_), who talked about task decorrelation and how to apply it to do this with maximum OPSEC: https://sensepost.com/blog/2024/dumping-lsa-secrets-a-story-about-task-decorrelation/

If you want to talk more about this, or if you have an idea I missed, ping me. I'll be happy to discuss.


## 2/ Raw Disk Dump

The famous one. I call it the forensic way to dump SAM, SECURITY, and SYSTEM...

The idea is to read `C:\Windows\System32\config\SAM`, `SECURITY`, and `SYSTEM`. That's all.

I was trolling. The idea is to read those files, but by opening the raw disk... because reading a file means `CreateFileW()`, and we can't do that for two reasons:

1) `CreateFileW("C:\Windows\System32\config\SAM")`: the file is locked. At boot, the Configuration Manager (the kernel component behind the registry) opens the hive files with share mode 0, so we get a sharing violation directly. As you can see in the screenshot, the error code is 32, `ERROR_SHARING_VIOLATION`, not an access denied.

![ERROR_SHARING_VIOLATION when opening SAM](/images/samphony/raw_disk_access_denied.png)

2) EDR. Same thing: it hooks `CreateFileW` (and/or `NtCreateFile`). The path looks like this:

```text
CreateFileW -> NtCreateFile -> I/O Manager -> filter manager (AV/EDR minifilters) -> ntfs.sys -> volume -> disk
```

At the minifilter, the EDR says: "Hmm, a process is trying to read SAM/SECURITY/SYSTEM..." -> volume -> disk.

Well, as a local Administrator or SYSTEM, you can read the raw disk. I mean you can open `\\.\PhysicalDrive0`.

The problem is that this is the whole disk :/. Finding SAM, SECURITY, and SYSTEM in there is like finding the charm in a king cake (French ref, or maybe I'm a cake on history).

But we can use the MFT to find those hives. Quick explanation: the MFT (Master File Table) is NTFS's database of every file and directory on the volume. Every file has at least one MFT record; the record contains its name and, for large files like the hives, the list of clusters where the data lives. Record 0 is the MFT itself. So we can scan the MFT for SAM, SECURITY, and SYSTEM, get their cluster lists, and read those clusters directly. At this point, the lock (the share mode 0 handle) is not a problem, and we don't go through the EDR minifilter...

At this point this looks like an INSANE technique that can't be detected. Spoiler: NO.

![EDR alert on raw disk access](/images/samphony/raw_disk.png)

EDRs can still catch this. If you go through NTFS (a transacted file, a copy, etc.), the minifilter gets a callback on the SAM file. On raw disk, NTFS isn't in the path, but the EDR can still monitor raw device access or correlate the exact cluster range you read.

An idea I used on a red team engagement was to save the hive with an NTFS transaction, plus a small trick to read SAM. On the raw disk side, the trick is simple: imagine the disk as a horizontal line indexed by clusters (that's where the MFT comes in ^^).

Let's say SAM is in the interval [x, y]. To read it, we read [x-100, y+100] (100 is just an example). This way there's no exact SAM-range read to correlate: you get SAM plus the adjacent content. You trim the extra bytes locally when you get the dump. This still works today :).

![Reading a window around the hive clusters](/images/samphony/adjacent.png)

I split this into two views here to make an important point:

There's no guarantee of contiguity. A file is defined by its `$DATA` runlist, not by a fixed `[x, y]` range.

- Within one run, clusters are physically contiguous.
- A file can have multiple runs: it can be fragmented, so other files' clusters can sit between two extents of SAM.
- SAM, SECURITY, and SYSTEM are independent files: their extents can be anywhere, in any order, with unrelated data in between. The MFT record order means nothing physically.

Example:

```text
SAM logical:  [VCN 0-7]     [VCN 8-15]      [VCN 16-31]
SAM physical: [LCN 1000-7]  [LCN 5000-7]    [LCN 200-15]
              ^ other files can live between these extents
```


The OPSEC level here is more interesting than with the previous techniques :)

There's also Volume Shadow Copy (VSS). I never used it; creating a disk snapshot is a big IOC nowadays.


## 3/ New? Dump From NLS

When I look at hive dumping tools and BOFs that do this, it's always the same thing (we talked about it earlier). No one is abusing NLS! So I'll tell you my story with NLS... and what came before it ^^

NLS stands for National Language Support. Windows uses it for everything locale-related: case mapping, collation/sorting, Unicode normalization, etc. The data lives in `.NLS` files under `%SystemRoot%\System32`. The registry key `HKLM\SYSTEM\CurrentControlSet\Control\Nls\Normalization` maps numeric IDs to those files. When an application needs the data, `NtGetNlsSectionPtr` asks the kernel to map the file for the requested ID. The kernel opens the file, maps it read-only into the process, and returns a pointer and a size.

![Example of NLS files in System32](/images/samphony/nls.png)

The confused-deputy part: the kernel trusts the registry value and maps whatever file the ID points to. It doesn't check that the file is actually an NLS file. And the path is relative to `System32`, so `config\SAM` resolves to `C:\Windows\System32\config\SAM`.

When I look for confused-deputy bugs in Windows, and when I find an arbitrary directory creation primitive, I always use James Forshaw's technique described here: https://googleprojectzero.blogspot.com/2017/08/windows-exploitation-tricks-arbitrary.html, to escalate it to hive dumping. It always required creating a folder, though. Then I noticed that Normalization is also configured by a registry key: we can change it, get the hives, and put it back!

So let's talk about a normal NLS operation in Windows:

![Normal NLS operation](/images/samphony/normal_nls.png)


But what if we change the Normalization key to point to SAM, SECURITY, and SYSTEM?

![Normal? NLS operation](/images/samphony/vuln_nls.png)


### The PoC

Relevant parts of the PoC:

```c
typedef NTSTATUS (NTAPI *PNtGetNlsSectionPtr)(ULONG SectionType, ULONG SectionData,
                                             PVOID *ContextData, PVOID *SectionPointer,
                                             PSIZE_T SectionSize);

/* Type 12 = Normalization on this build. */
st = pNtGetNlsSectionPtr(12, targets[i].id, NULL, &p, &s);
```

![NTDLL syscall](/images/samphony/ntdl_syscall.png)


We resolve `NtGetNlsSectionPtr` dynamically from ntdll, so there's no import to flag. We create a random ID, check it doesn't collide, set it to `config\SAM`, and call the API. The kernel resolves the ID through the registry, opens the file under `System32`, and maps it. Then we delete the temporary value:

```c
RegSetValueExW(key, targets[i].value_name, 0, REG_SZ,
               (const BYTE *)targets[i].path,
               (DWORD)((wcslen(targets[i].path) + 1) * sizeof(WCHAR)));

/* ... map ... */

RegDeleteValueW(key, targets[i].value_name);
```


The PoC then writes the mapped blobs into a single `dump.enc` container, you should encode your loot in memory before writing anything to disk, if you didn't that, you will get a free kiss from the EDR, it looks for regf header using his minifilter...

![Kiss for writing on disk directly](/images/samphony/writing_to_disk.png)


Here is an example of an alert when we try to write the hives directly to disk.

PoC in the latest windows (Thanks @azoxlpf for screenshots xD).

![PoC in the latest Windows](/images/samphony/dump_in_windows.png)

![PoC in the latest Windows](/images/samphony/dump_in_windows2.png)


### OPSEC

- We bypass the lock on the hives. It's the kernel that reads them, not us. The share-mode check (`ShareMode = 0`) applies when a new user-mode file object is opened. `NtGetNlsSectionPtr` doesn't do a normal `CreateFileW`: it asks the kernel NLS loader to open and map the file as a section in kernel context, so the user-mode sharing check that gives us error 32 is not the one being applied. We get a read-only mapping, not a file handle.
- There's no user-mode read IRP on `SAM`: the kernel maps the file as a section.
- We do query/set/delete values in `Nls\Normalization`, so registry callbacks could see those operations. The point is the EDR driver I checked didn't monitor this key.
- **The weak point:** we modify a key. When I checked one EDR driver, it didn't even register callbacks for this key; it watches `ImagePath`/`ServiceDll`/CLSID keys instead (COM hijacking, persistence, UAC bypasses...).

OPSEC sauce check: this was tested against **three top commercial EDRs**. No alert. Not even a "why is this process reading the raw disk?" event. Your mileage may vary depending on the product and the config, but the recipe is quiet.


## Final Words

Can we call it new? It's new in offensive use, I didn't find a public tool doing exactly this. If you already have one, credits to you ^^.

Me, @azoxlpf, and @Defte_ and other coworkers from OrangeCyberdefense, discussed this SAMphony today. @azoxlpf is cooking a nxc module for this. Stay tuned :)

0x3lk
