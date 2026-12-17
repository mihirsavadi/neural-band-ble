# Where this project stands

Updated 2026-12-17. **Picking this up again? Read this first**, then [README.md](README.md) for setup and
[PROTOCOL.md](PROTOCOL.md) for how the band talks. Private notes, recordings and the owner key are kept outside this public
repo. If the parent folder has `READING-NOTES.md` and `HANDOVER.md`, read them too; the notes are newer and win.

## The goal

Stream everything from a Meta Neural Band to a PC and show it on a simple local page, as a base for better gesture recognition.

## The open problem: raw EMG is lost

Through the Android phone, 23 to 60% of raw EMG goes missing. Others got clean EMG on Linux and Mac. Background:
[PROTOCOL.md section 17](PROTOCOL.md#17-raw-emg-loss).

| Idea | State |
|---|---|
| The phone asks for pieces of 251 bytes. With a 4-byte header that is 255, too big for one 251-byte radio packet, so each piece may cost two | **Main suspect, unproven** |
| Another Bluetooth device takes radio time. One was on 7.5 ms slots during the last run (46% lost) | Possible, unproven |
| The phone runs out of flow-control credits to give the band | Not measured yet |
| Our firmware is newer than the one that was clean on Linux | Possible; only a Linux test can tell |
| Subrating (the phone and band agreeing to use 1 slot in 5), or the band skipping slots | Ruled out |
| Loss in the air, or in our decoder | Ruled out |

## Next step: one 20-second run with Android's Bluetooth log

The first try made no log: switching Bluetooth off and on does not restart the logger. **Reboot instead.**

1. Phone: Developer options > *Bluetooth HCI snoop log* > **Enabled** (not Filtered). Reboot. Check it is still Enabled.
2. Switch off or move away other Bluetooth devices, including any tracker tag in Google's Find Hub.
3. Let go of the band in Air Gestures. Put the band on. Connect the phone by USB, unlock it and open Band Bridge.
4. `python neural_band.py stream emg --seconds 20 --record captures/hci.jsonl`
5. `adb -d bugreport bugreport.zip`, **in a private folder outside the repo and any synced folder**. Takes a few minutes.
6. `python hci_log.py bugreport.zip`
7. Delete the bug report, set the log back to Disabled and reboot. The log holds keys and addresses of every Bluetooth device.

| What the report shows | Meaning | Then |
|---|---|---|
| Radio packet sizes alternate 251 and 4 | The main suspect is right. Android sets this size and our app can't | Go to Linux |
| Band out of credits for much of the time | The phone is holding the band back | Go to Linux; also look at how Band Bridge reads |
| Credits fine, 251-byte packets, few per slot | One of the two radios stops early. The log can't say which | Go to Linux |
| Little loss | The other Bluetooth device was the cause | Repeat with it on, to be sure |

## After that: the same test from Linux

Not started. It shows whether the phone or the band's firmware is at fault.

- Boot the laptop from a Linux USB stick, kernel 6.16 or newer for its Intel radio (8086:e476). WSL can't reach that radio.
- Write a small Linux bridge: pair, read the PSM, open the L2CAP channel, and speak the protocol of `Bridge` in `neural_band.py`
  on port 8444. Then everything else works unchanged, with `--no-adb`. A large receive MTU (kinesis-linux uses 8192) is a good start.
- The band talks to one host at a time. A new host must pair: hold the button 3 s, **not 16 s, which is a factory reset**.
- Run the same 20 seconds. Clean means the phone was the limit. Similar loss points at the firmware.

## Still to check

- Real gestures, and whether the wrist view and drawing directions are right
- Whether the vibration is felt
- Replies without type words: handled, but only tested against a simulated band
- Untried: the combined EMG and motion stream (flag 17), compressed EMG, handwriting, accelerometer

## Rules

- **Ask the owner before writing any new setting to the band.** Some stay after disconnecting. The code only writes
  `deviceState = active`, on every connection.
- Never send firmware updates: they can't be undone.
- Never commit the owner key, recordings, Bluetooth logs, bug reports, serial numbers or device addresses.
- Run `python -m unittest` before committing.
