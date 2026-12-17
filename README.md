# neural-band-ble

Use a Meta Neural Band you own with your PC: live motion, gestures and raw muscle signals, with no Meta
glasses. Data goes from the band to an Android phone over Bluetooth, then to the PC over USB. After the
one-time setup it needs no internet.

- **[STATUS.md](STATUS.md): where the project stands and what to do next**
- [Every day](#every-day): start the dashboard
- [First-time setup](#first-time-setup): do this once
- [If something goes wrong](#if-something-goes-wrong)
- [What works](#what-works)
- [Why the phone? Other ways to connect](#why-the-phone-other-ways-to-connect)
- [Build on it](#build-on-it): Python, recordings
- [Protocol notes](#protocol-notes), and the full reference in [PROTOCOL.md](PROTOCOL.md)

## Every day

1. In **Air Gestures** on the phone, tap the power button so it lets go of the band. The band talks to one
   app at a time.
2. Plug the phone into the PC and unlock it.
3. Put the band on, then double-click **`start-dashboard.bat`**. Your browser opens.
4. Press **Connect**. Band Bridge opens on the phone by itself. Leave it on screen.

| On the page | What it does |
|---|---|
| **Wrist** | 3D view of your arm. Point at the screen and press *Face forward* to line it up. |
| **Air drawing** | Your hand steers the cursor. Hold thumb and index finger together to draw. |
| **Gestures** | Every swipe, tap and pinch the band recognizes |
| **Muscle data** | Turns on the 8 raw sensors. Leave it off for smooth motion: it overloads the link. |
| **Buzz** | Vibrates the band |
| **Record** | Saves everything to `~/.neural-band/captures` |

To stop, press **Disconnect**, then Ctrl+C in the black window.

**No band or phone to hand?** Play back a recording:
`start-dashboard.bat --replay C:\path\to\recording.jsonl`

## First-time setup

1. **Claim the band.** Install [Air Gestures](https://gitlab.com/896kb/air-gestures-android) on the phone (a
   separate app by 896kb). Use *Setup > Claim*, and pair from inside the app, not from Android's Bluetooth
   settings. This needs one Meta sign-in.
2. **Export the key** with *Setup > Export the key*. Save it on the PC as
   `C:\Users\<you>\.neural-band\air-gestures-band.json`. Anyone who has this file can control your band, so
   keep a private backup and never commit it.
3. **Turn on USB debugging** on the phone, plug it in and tap *Allow*.
4. **Install Band Bridge** (our app): `adb install -r app-debug.apk`, then open it and allow *Nearby devices*.
   See [Build the bridge](#build-the-bridge).
5. **Python 3.11 or newer:** `pip install -r requirements.txt`

## If something goes wrong

| What you see | Try this |
|---|---|
| Phone not found over USB | Use a data cable, unlock the phone, accept the USB debugging prompt |
| Stuck on "connecting", or "no answer" | Turn the band off in Air Gestures; move the band and phone closer |
| "band disconnected (status 133)" | Wait. This happens now and then, and the dashboard retries by itself |
| Connected, but no gestures | Press Disconnect, then Connect. Wear the band snugly |
| "belongs to a different owner key" | The band was claimed again. Export the key again |
| Motion is jumpy | Turn Muscle data off |
| Android says "An app is needed" | You are in Android's Bluetooth settings. Pair from Air Gestures instead |

## What works

Tested on 2026-12-17 with one band (firmware build 1107599527, right wrist), a Galaxy SM-S948U1 (Android 17)
and Windows 11.

| Piece | State |
|---|---|
| Login, device info, config, battery | Works |
| Motion (gyro and orientation) | Works, 0% lost in a 15-second test |
| Vibration | Works; the band accepts the request |
| Raw muscle data (EMG) | Arrives, but **23-60% is lost** |
| On-band model scores (`inference`) | Arrive; tested only together with EMG |
| Gestures | Subscription works; not yet checked with real gestures |
| Wrist view and air drawing directions | Follow 896kb's measurements; not yet checked on this band |
| Older firmware (scheme 3) | Offline tests only |

**The open problem is EMG loss.** The band itself throws data away, in blocks, before encrypting it: it looks like
its send queue fills because the link drains too slowly. Others have recorded minutes of EMG with nothing lost on a
Mac and on Linux, so clean data is possible. We don't know yet whether the phone or our newer firmware is the limit.
Details: [PROTOCOL.md](PROTOCOL.md#17-raw-emg-loss).

## Why the phone? Other ways to connect

The band needs a kind of Bluetooth connection called an *LE L2CAP channel*. Windows apps are not given access to
it, whatever radio the PC has.

| Route | Verdict |
|---|---|
| **Android phone + Band Bridge** | What this repo uses |
| Windows with built-in Bluetooth | Not possible from a normal app |
| WSL with built-in Bluetooth | Not possible when the radio is on PCI Express, as here: WSL can only borrow USB devices |
| **Linux booted on the PC**, built-in Bluetooth | Should work. Kernel 6.16+ supports this Intel radio (8086:e476), and [Air Gestures for Linux](https://gitlab.com/896kb/air-gestures) uses this route. Our program has no Linux bridge yet |
| USB dongle (TP-Link UB500) | Should work, on Windows through [Bumble](https://google.github.io/bumble/) or passed to WSL. Untested with this band |

Anything that can open the channel and speak the small protocol in `Bridge` (`neural_band.py`) can replace the
phone.

## Build on it

| File | What it is |
|---|---|
| `neural_band.py` | The protocol, and a command line. Start here |
| `dashboard.py`, `dashboard.html` | The live page and its small local server |
| `bridges/android-bridge/` | Band Bridge, the phone app. It only passes encrypted bytes and holds no key |
| `PROTOCOL.md` | The full protocol reference |
| `STATUS.md` | Where the project stands, and the next step |
| `hci_log.py` | Reads an Android Bluetooth log, to find out why EMG is lost |
| `test_neural_band.py`, `test_hci_log.py` | Tests, no band needed: `python -m unittest` |

```sh
python neural_band.py info
python neural_band.py stream gestures gyro quat --seconds 30
python neural_band.py stream emg --seconds 120 --record captures/fist.jsonl   # also prints the loss
python neural_band.py buzz
```

In your own script:

```python
import neural_band as nb

def on_event(event):
    if event["type"] == "gesture":
        print(event["finger"], event["action"])

nb.adb_forward(nb.BRIDGE_PORT)
nb.run(nb.Owner.load(nb.DEFAULT_KEY), ("gestures",), 30, on_event)
```

**Recordings** hold one JSON object per line. `host` is the PC's clock in seconds, `seq` counts messages (a jump
means lost data) and `t_us` is the band's clock.

| `type` | Fields |
|---|---|
| `gesture` | `finger`, `action`, `derived` |
| `gyro` | `xyz`, about 0.07 degrees per second per count |
| `quat` | `q`, read as w, x, y, z |
| `device` | `build`, `model` (in use when you connected), `models`, `protocol` |
| `battery` | `percent`, `charging`, `celsius`, `millivolts`, `milliamps`, `seconds`. The last four follow other projects' notes |
| `log`, `update` | The band's own log lines (`text`), and other messages it sends unasked (`hex`) |
| `emg` | `raw`: base64, 16 samples x 8 sensors, unsigned 16-bit little-endian, 2048 samples a second |

### Build the bridge

Open `bridges/android-bridge` in Android Studio. Or, from that folder, with `JAVA_HOME` set to Studio's `jbr`
and `ANDROID_HOME` to the SDK:
`java -cp gradle/wrapper/gradle-wrapper.jar org.gradle.wrapper.GradleWrapperMain assembleDebug`

## Protocol notes

The short version. **[PROTOCOL.md](PROTOCOL.md) is the full reference**: every known message and field, where each fact
comes from, and whether we have seen it. **Live** here means we have seen it on our band.

| Layer | What to know |
|---|---|
| Find the channel | GATT service `feb8`, characteristic `2d41da7c-82b6-42aa-b34e-e2e01df8cc1a` holds the L2CAP channel number: 129 on newer firmware (**live**), 255 on older. Wait 2 s before reopening a closed channel |
| Encryption (AirShield) | P-256 key exchange, then AES-256-CBC with an 8-byte HMAC. Newer firmware uses scheme 26 (**live**), older uses 3 |
| Login | The owner key signs a challenge (EnableTrust), then EndLinkSetup |
| Messages (DataX) | Channel and type, then protobuf. Newer firmware adds channel bits: route on `channel & 0x80ff` |
| Streams, channel 5 | 2 EMG, 3 gestures, 4 model scores, 6 gyro, 8 orientation (**live**) |
| Settings, channel 6 | Some writes **stay on the band** after disconnecting. We only write `deviceState = active` |
| Vibration, channel 6 | Field 17: duration and strength 0-255 (**live**) |
| Handwriting | Needs firmware build 64+. 100 scores per frame; the symbol table is in band-core's `handwriting.rs`. Not implemented here |
| Firmware | Updates can't be undone: the band refuses older versions |

Our sources disagree on the order of the orientation values. We use w, x, y, z, which kinesis checked by measuring arm
positions.

## Credits

- [callbacked](https://github.com/callbacked): neural-band-poc and kinesis, the original work
- [896kb](https://gitlab.com/896kb): band-core and Air Gestures, including newer firmware and the motion axes
- [kektobiologist](https://github.com/kektobiologist): vibration, handwriting and gesture-learning experiments
- David Ljung Madison Stellar: firmware updates and handwriting in Air Gestures
- [iinsaane](https://github.com/iinsaane/neural-band-poc/tree/contrib/native-dashboard): message and stream names, and clean EMG on Linux
- [macedonga](https://github.com/macedonga/visor): message framing and motion units, in Visor
- [zhuowei](https://github.com/zhuowei/Starcruiser-mac): the AirShield and DataX groundwork

Licenses: [NOTICE.md](NOTICE.md). Not affiliated with Meta.
