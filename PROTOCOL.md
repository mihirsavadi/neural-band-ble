# Meta Neural Band protocol reference

Every message and field we know of, how to decode it, who worked it out, and whether we have seen it on our own band.
None of it is official. Meta publishes no specification, and any firmware update can change it.

- [How to read this](#how-to-read-this)
- [1. Bluetooth link](#1-bluetooth-link)
- [2. AirShield: encryption](#2-airshield-encryption)
- [3. DataX: messages and channels](#3-datax-messages-and-channels)
- [4. Login and link setup](#4-login-and-link-setup)
- [5. Claiming a band](#5-claiming-a-band)
- [6. Requests and replies](#6-requests-and-replies)
- [7. Device info](#7-device-info)
- [8. Battery](#8-battery)
- [9. Streams](#9-streams)
- [10. Settings (ConfigReq)](#10-settings-configreq)
- [11. Named settings (Uniband)](#11-named-settings-uniband)
- [12. Vibration](#12-vibration)
- [13. Handwriting](#13-handwriting)
- [14. Standby](#14-standby)
- [15. Firmware updates](#15-firmware-updates)
- [16. Other services](#16-other-services)
- [17. Raw EMG loss](#17-raw-emg-loss)
- [18. Where sources disagree](#18-where-sources-disagree)
- [19. Unknown](#19-unknown)
- [20. Sources](#20-sources)

## How to read this

| Status | Meaning |
|---|---|
| **Ours** | Seen on our band: firmware build `1107599527`, revision `1182cad10349+`, right wrist, December 2026 |
| **Others** | A source reports it from a real band, but we have not seen it |
| **Schema** | A name or number recovered from Meta's apps. Nobody we read has shown a band using it |

Letters in brackets, like [BC], are the [sources](#20-sources). Several share code: BC, KL, LU, BA and HA all descend
from KI, so agreement between them is not independent confirmation. "Protobuf field 3" is written **3**. A `?` marks a
guess. All protobuf messages use normal protobuf encoding; our reader is `pb_parse` in `neural_band.py`.

**Some writes stay on the band after you disconnect.** They are marked ⚠ below. Read the old value first and put it back.

## 1. Bluetooth link

| Fact | Status | Source |
|---|---|---|
| Name starts with `Meta Band` | Ours | KI, BC |
| A claimed band may advertise without a name: service `FD5F`, company `0x01AB` | Others | KB firmware, x3-neural-band |
| Address is private and changes; a fixed identity address appears once bonded | Others | HD |
| GATT service `0000feb8-0000-1000-8000-00805f9b34fb` | Ours | CB |
| Characteristic `2d41da7c-82b6-42aa-b34e-e2e01df8cc1a` holds the L2CAP PSM, u16 little-endian | Ours | CB |
| PSM is 129 on newer firmware, 255 on older | 129 Ours, 255 Others | HD, CB |
| Reading it starts Bluetooth pairing on a new host | Others | BC |
| Then open an LE credit-based L2CAP channel on that PSM; everything below runs on it | Ours | CB |
| The band's receive MTU is 970 bytes (older firmware) | Others | KL |
| One host at a time | Others | BC |
| Wait about 2 s before reopening a channel you just closed (our bridge does) | Others | Air Gestures Android |
| The band moves the connection interval to 15 ms whatever you ask | Ours | also BA |
| Standard GATT battery level `2A19` and firmware revision `2A26` also work | Others | KB |
| Hold the button 3 s for pairing mode, about 16 s for factory reset | Others | BC |

Treat the channel as a byte stream. A read can hold part of a record or several records.

## 2. AirShield: encryption

### Key exchange

Both sides send two plaintext DataX messages (section 3) on service 5, link setup. Status: **Ours**. Schema from ZW, with
the names of 6, 7 and 9 from VI.

**RequestEncryption**, words `0x81000005 0x02000001`, channel `0x8001`

| Field | Type | Meaning |
|---|---|---|
| 1 | bytes 64 | Temporary P-256 public key, x then y, no `04` prefix |
| 2 | bytes 16 | Random challenge |
| 3 | int | Curve; 0 = P-256 |
| 4 | int | Supported schemes as a bitmask. We send 31. Older bands offer 3, newer 27 |
| 5 | bytes, repeated | Key hint, 12 bytes when present |
| 6 | int | Quirks; 0 on the band |
| 7 | int | AirShield version: 16 (`0x10`), or 17 (`0x11`) on newer devices. We send 16 |

**EnableEncryption**, word `0x02000002`, channel `1`

| Field | Type | Meaning |
|---|---|---|
| 1 | bytes 64 | The same public key |
| 2 | bytes 32 | Random seed |
| 3 | bytes 16 | Starting IV for this sender's records |
| 4 | u32 | Starting record counter |
| 5 | int | Scheme chosen: 3 older, 26 newer |
| 6 | int | Quirks |
| 7 | bool | Phased link setup supported (schema) |
| 8 | int64 | Supported link setup services (schema) |
| 9 | int | Link switch version (schema) |

### Keys

`S` is the raw 32-byte ECDH secret, `H` = SHA-256(S), `C` the **receiver's** challenge and `R` the **sender's** seed.
Each direction has its own key. HKDF is HKDF-SHA256 with info `AirShield` and 32 bytes of output.

| Scheme | Encryption key | MAC key | MAC prefix | Status |
|---|---|---|---|---|
| 3 | HKDF(H, salt = SHA-256(H‖C‖R)) | same | none | Others [CB, KL]; ours offline only |
| 26, 27 | HKDF(S, salt = SHA-256(C‖R)) | same | `02 02 00 00` | 26 **Ours**; 27 Others [KB] |
| 31 (glasses) | HKDF(S, salt = SHA-256(C‖R)) | HKDF(S, salt = SHA-256(R‖C‖`hmac_derive`)) | `02 02 00 00` | Others [ZW, CB] |

Scheme bit 4 means "separate MAC key" [VI], which is why 26 and 27 don't have one.

### Records

After the exchange, the first byte of each record says what it is.

| First byte | Layout | Handling |
|---|---|---|
| `40` | `40`, MAC (8), blocks − 1 (1), ciphertext | Ours. Our data |
| `41`, `42` | same shape | Relayed for another device. Skip |
| `01`, `02` | id, length − 1, payload | Relay, plaintext. Skip |
| `81`, `82` | id, code | Relay control. Skip. Codes [VI]: 0 open, 1 lost, 2 rejected, 3 no route, 4 open to advertise, 5 connect; `80` starts a longer form |

- Cipher: AES-256-CBC. The next record's IV is the last 16 ciphertext bytes of this one.
- MAC: first 8 bytes of HMAC-SHA256 over prefix ‖ counter (u32 little-endian) ‖ (blocks − 1) ‖ ciphertext. Check it before
  decrypting. The counter then goes up by 1 and wraps at 2³².
- Padding: `n` bytes of value `0xC0 + n`. Schemes 26 and 27 always pad, 1 to 16 bytes, so strip it from every record.
  Scheme 3 leaves an already aligned record unpadded, so only leftover bytes can be padding.
- A record holds at most 4,096 bytes of plaintext. One message can span records on newer firmware (**Ours**).
- A missing record breaks the counter and every MAC after it. A link that keeps running has lost no records.

## 3. DataX: messages and channels

```
u16 big-endian   bit 15: type words follow; low bits: length of everything after the channel
u16 big-endian   channel
u32 big-endian   zero or more type words (bit 31: another word follows)
payload          usually protobuf
```

**Type words** are tags [VI]. Byte 0 is the "more" bit plus a tag number; the low 16 bits are the value.

| Tag | Meaning | Example |
|---|---|---|
| 1 | Service | `0x8100ce56`: service 52822, the input service, and another word follows |
| 2 | Message type | `0x02000314` |
| 3 | Result or error | `0x0300c001` |
| 4 | Message type, and the channel closes | (schema) |

- A message without words keeps the last type used on its channel (**Ours**).
- Service 0 means the channel closed [VI]. That explains the `0x01000000` message KL could not identify.
- Bit 15 of the channel is set by whoever opened it. A reply comes back on the same number with the bit flipped.
- Newer firmware adds other channel bits that change per connection (`0x9c01`, `0x9801`, `0x9501` for `0x8001`). Route
  on `channel & 0x80ff` (**Ours**), but acknowledge on the raw number with bit 15 cleared.
- Skip one unreadable message instead of dropping the link. The record it came in was genuine [BC].
- Newer firmware can send a reply without words after a log or error message on the same channel. BA treats a wordless
  message there with fields **1** and **2** as a reply. `neural_band.py` does too, if **2** is a result code (0 to 5). Tested
  offline only.

**General error codes** (low 16 bits of a tag 3 word), from the band's own library [CB]:

| Code | Name | Code | Name |
|---|---|---|---|
| `c001` | service not found | `d001` | unknown type |
| `c002` | service lost | `d002` | deprecated type |
| `c003` | out of channels | `d003` | removed type |
| `c004` | internal error | `d004` | bad type |
| `c005` | message overflow | `d005` | missing type |
| `c006` | channel closed | `d010`, `d011` | bad request, bad response |
| `c010` | service restored | `d020`, `d021` | serialize failed, deserialize failed |

`c001` on the input service usually means the login didn't happen [KL].

## 4. Login and link setup

Service 36 (`0x24`), identity. Status: **Ours**, except where noted.

1. **EnableTrust**, host to band, channel `0x8002`, words `0x81000024 0x02001000`

   | Field | Meaning |
   |---|---|
   | 1 | SHA-256 of the owner's 64-byte public key |
   | 2 | Signature, 64 bytes r‖s, P-256 ECDSA over the digest below |
   | 3 | Provisioning capabilities; KB and VI send 2. We leave it out and it works |

   `digest = SHA256( SHA256(receiver challenge ‖ receiver temporary key) ‖ SHA256(sender seed ‖ sender temporary key) )`.
   The digest is signed directly, without hashing again. VI also keeps `s` in the lower half; we don't.

2. **Result** on channel 2: `0x03001000` accepted, or an error.

   | Code | Meaning | Code | Meaning |
   |---|---|---|---|
   | `1000` | success | `1041` | invalid nonce |
   | `1001` | failure | `1042` | wrong Meta account |
   | `1002` | not supported | `1043` | a different owner key |
   | `1003` | unavailable | `1044` | invalid signature |
   | `1010` | key not found | `1045` | invalid time |
   | `1040` | invalid receipt | | |

3. **EnableTrustEC** (`0x02001001`), band to host, on a channel the band opened: **1** 12-byte hint, **2** the band's
   signature over the digest with the roles swapped, **3** capabilities (1 seen). Check **2** if you have the band's key,
   then answer `0x03001000` on that channel with bit 15 cleared. It may arrive before step 2, or without type words [HA].
4. **EndLinkSetup** (`0x02001000`) on `0x8001`, both ways: **1** state (1 = main link, 0 = ready), **2** 16-byte stream id,
   **3** 16-byte link id, **4** user data (schema). We send **1** and **2**, and it works. VI says glasses want valid
   version 4 UUIDs. A reply without **1** means another device holds the band [BC].

The whole login repeats on every connection. Ownership itself survives restarts.

## 5. Claiming a band

Claiming replaces the band's owner key. It needs a Meta sign-in once, and the band in pairing mode. We used the Air
Gestures app for it and have not run these messages ourselves. Status: **Others** [CB, KB, BC]. Channel `0x8002`,
service 36.

| Step | Send | Band answers |
|---|---|---|
| 1 | `0x02003000`, empty | `0x02003001`: **1** device certificate, **2** serial number, **5** second certificate |
| 2 | `0x02002000`, empty | `0x02002001`: **1** 16-byte nonce |
| 3 | Meta's `pair_request`: certificates, serial, nonce, new public key | a pending receipt and its signature |
| 4 | `0x02002002`: **1** signature (DER), **2** receipt text | `0x02002003`: **1** signature, **2** the band's receipt |
| 5 | Meta's `pair` with the band's receipt | a final receipt, its signature and sometimes the band's public key |
| 6 | `0x02002004`: **1** signature, **2** final receipt | `0x02002005`, empty: done |

Receipts are signed text, so pass them on byte for byte. **Save the new private key before step 6**, because the band
may accept it even if its answer never arrives. HTTP details are in CB's `docs/enrollment-flow.md`.

## 6. Requests and replies

The input service is service 52822 (`0xce56`). The first request on a channel carries `0x8100ce56 0x02000314`. Later
ones carry no words. Replies have type `0x02000315`. You choose the channel numbers; ours are below.

| Our channel | Use |
|---|---|
| `0x8003` | Device info |
| `0x8005` | Streams |
| `0x8006` | Settings and vibration |
| `0x8008` | Battery |

**Request**: **1** is your request id, plus one of these. **Reply**: **1** the same id, **2** the result, plus one of these.

| Request field | Reply field | Name | Status |
|---|---|---|---|
| 2 | 3 | Battery | Ours |
| 3 | 4 | Device info | Ours |
| 4 | 5 | Stream control | Ours |
| 5 | 6 | Settings (config) | Ours |
| ? | 7 | Time sync. Reading worked; setting was refused [II] | Others |
| 7 | 8 | Firmware update | Others [BC, II] |
| ? | 9 | Opaque info | Schema |
| 9 | 10 | Bulk transfer | Others [BC] |
| ? | 11, 13 | Integration test, tailor | Schema |
| 11 | 12 | Gesture acknowledgement | Others [VI] |
| 12 | 15 | Bug report | Schema |
| 14 | 14 | Named settings (Uniband) | Others [KB, KI, LU] |
| ? | 16, 17, 19, 20, 21 | System settings, aggressor, device identity, study event, pipeline event | Schema |
| 17 | 18 | Vibration | Ours |
| 21 | 22 | Detector (band tightness and similar) | Schema; sent but never answered [II] |
| ? | 23 to 27 | Health, bio-impedance (3), stream update acknowledgement | Schema |

Reply numbers come from II. Request and reply numbers don't follow one rule, so don't guess the `?` ones.

**Result codes**: 0 unknown error, 1 success (**Ours**), 2 error, 3 timeout, 4 send error, 5 no connection [II].

**Unasked updates** have type `0x02000316`: **2** battery update [VI], **3** → **1** a line of the band's own log [BC],
**16** stream change {1 lost, 2 info, 3 active, 7 sequence} (schema, II).

**Gesture acknowledgement**: {1 the gesture's sequence number, 2 source (2 = Android app), 3 topology (0 = direct)}. VI sends
one per gesture. Nobody else does, and gestures still arrive.

## 7. Device info

Send an empty field 3. The reply's field 4 holds:

| Field | Meaning | Status |
|---|---|---|
| 1 | Manufacturer | Others [KL, II] |
| 2 | Firmware revision | Ours: `1182cad10349+` |
| 3 | Software revision, the build number | Ours: `1107599527` |
| 4 | Hardware revision | Ours: `PVT_SPARE_1` |
| 5 | Model in use now: `cc_od_…` for gestures, `ia_od_…` when in standby | `cc_od_…` Ours; standby Others [BC]. II names it "model number" |
| 6 | Serial number. Personal, so don't log it | Others |
| 7, 8 | EMG and motion sample rates? | Others [KL] |
| 9 | Model id | Schema |
| 10 | All model ids, repeated | Ours |
| 13, 14 | Release branch, second software revision | Schema |
| 15 | Input protocol version. 2 or more allows the newer stream request | Others [VI]. Our band doesn't send it |
| 18 | Two more model ids, perhaps waiting for an update? | Others [KL] |

Models on our band: `cc_od_resetlstm_F1017719999_260108` (gestures), `ia_od_F1068590897_260418` (wake),
`hw_t59_f1076659698_260503` (handwriting), `Ceres_BOD_v48`, `Ceres_PLI_Detect_v38`, `tightness_f1032497175_260207`.

## 8. Battery

Send an empty field 2. The answer is in reply field **3**, then **1**.

| Field | Type | Meaning | Status |
|---|---|---|---|
| 1 | int | Percent | Ours |
| 2 | int | Charging, 0 or 1. Missing means unknown | Ours |
| 3 | float | Temperature, °C | Ours: 31.05; meaning from KL, BA, VI |
| 4 | int | Millivolts | Ours: 4268 |
| 5 | signed int | Milliamps. BA saw a negative value while charging | Ours: 11 |
| 6 | int | Seconds counter. VI calls it a clock, KL uptime | Ours |

## 9. Streams

### Turning streams on and off

Send field 4 with one flag per stream: 1 on, 0 off. An empty field 4 asks what is on. The reply lists every flag.
**Turn a stream off on the channel that turned it on.** Another channel is a separate subscription [CB].

Newer form, when device info **15** is 2 or more [VI, II]: **36** map of {1 stream type, 2 on}, **35** priority, **37** use case
name. VI sends 90 and `GenericC50`; II says only 0 is defined. Our band accepts the older flags. We haven't tried the map.

### Every stream

A stream's message type is `0x02000200` + its type number. Names come from Meta's app [II]. A band listed every flag from 2 to 31
except 14, 15, 21 and 24 [KL], which shows it knows the flags but not that they send anything.

| Flag | Type | Message | Stream | Status |
|---|---|---|---|---|
| 2 | 10 | `0x0200020a` | **Raw EMG** | Ours |
| 3 | 13 | `0x0200020d` | **Gestures** | Subscription ours, events Others |
| 4 | 12 | `0x0200020c` | **Model scores** | Ours |
| 5 | 16 | `0x02000210` | **Accelerometer** | Others [VI] |
| 6 | 15 | `0x0200020f` | **Gyro** | Ours |
| 7 | 17 | `0x02000211` | **Magnetometer**. KI says the band has none | VI code only |
| 8 | 18 | `0x02000212` | **Orientation** | Ours |
| 1 | 11 | | Raw motion | Schema |
| 9 | | | Wake status | Schema |
| 10 | | | Logging | Schema |
| 11 | | | Telemetry | Schema |
| 12 | 27 | | Battery updates | Schema |
| 13 | 25 | | Device telemetry | Schema |
| 14, 15 | 31, 30 | | BTI, PPG (pulse light sensor) | Schema; not on KL's band |
| 16 | | | Device state | Accepted [II] |
| 17 | 41 | | **Raw EMG and motion in one batch** | Schema, untried |
| 18, 20, 25 | 40, 42, 44 | | CSA, ACLO raw, DCLO raw | Schema |
| 19 | | | Config update | Schema |
| 22 | | | Uniband | Used for handwriting [KI, LU, KB] |
| 23 | 43 | | Pipeline event | Used for handwriting |
| 24 | 32 | | Touch | Schema; not on KL's band |
| 26 | 45 | | Raw preprocessing | Schema |
| 27 | 28 | | Detector update | Schema |
| 28 | 26 | | Kwaltz telemetry | Schema |
| 29 | 46 | | Band orientation result | Flag accepted [HD] |
| 30, 31, 32 | 47, 48, 49 | | Band orientation state, CMSJ, VCM event | Schema |
| 33, 34 | 50, 51 | | Health batch, bio-impedance | Schema |
| 38, 39, 40 | 52, 53, 54 | | On-body state, wrist tilt, wrist down | Schema |
| 41, 42 | 201, 202 | | Thermal, inference detector | Schema |
| 43 | 203 | | Inference text | Flag accepted [HD] |
| 44, 46 | 29, 33 | | Health event, health state | Schema |
| 45, 48, 49 | 55, 57, 58 | | Trackpad, Metalift capture, grip strength | Schema |
| 47 | 56 | | Heart rate | Request accepted, no data seen [II] |

With the newer form, gestures can also come as separate types: 60 to 70 (press, release, click, up, down, left, right, wake,
swipe in, swipe out, ia) and 100 to 109 (the derived actions below). VI also asks for 150 to 156 and 200.

### Fields every sample shares

**1** sequence number, **2** timestamp in microseconds. EMG and motion count from the band's own clock. Gestures seem to
use wall-clock time [CB], so don't compare the two directly. On our band the clock once jumped right after connecting.

### Raw EMG (Ours)

**3** is 256 bytes: 16 samples × 8 channels of u16 little-endian. All 8 channels of sample 1 come first, then sample 2, and so on.
2,048 samples a second, so 128 messages a second, 7,812.5 µs apart.

```python
values = struct.unpack("<128H", data)
samples = [values[i:i + 8] for i in range(0, 128, 8)]
```

Only decode this way if the settings report 2048 Hz, 8 channels, 16 bits, batch 16 and encoding 0. Values sit on a
fixed offset, so subtract each channel's average. No source has measured volts per count or which electrode is which.

### Gyro (Ours)

**3** is 3 × i16 little-endian, x y z, 128 a second. Multiply by 0.07 for degrees per second. The band reports that scale
itself [KL], and it equals the 0.0012217305 rad/s in VI. Turning the wrist is mostly rotation around y, the forearm.

### Orientation (Ours; direction from KI)

**3** is 4 × float32 little-endian: **w, x, y, z**, 128 a second. It turns a direction in the band's frame into the room's
frame. In the room, +z is up. On the band, +y runs along the forearm: toward the hand on a right wrist, toward the elbow on
a left wrist set to left. Compass direction is only relative. KI measured this with timed arm positions.

### Accelerometer and magnetometer (Others)

Both are 3 × i16 in **3**. Accelerometer: 0.000244 g per count, ±8 g [KL], which equals 0.0023928 m/s² [VI].

### Gestures (events not yet seen by us)

| Field | Meaning |
|---|---|
| 3 | Finger: 0 unknown, 1 thumb, 2 index, 3 middle, 4 not applicable |
| 4 | Action: 0 unknown, 1 press, 2 release, 3 tap, 4 double tap, 5 click, 6 up, 7 down, 8 left, 9 right, 10 wake, 11 swipe in, 12 swipe out, 13 ia, 14 partial press, 15 partial release, 16 partial click, 17 to 20 partial up, down, left, right |
| 5 | Derived action: 0 unknown, 1 single tap, 2 double tap, 3 hold, 4 release, 5 up, 6 down, 7 left, 8 right, 9 press, 10 hold release |
| 12 | Synthetic: the band tidying up, not a real gesture. Ignore it for actions |

One movement can arrive twice, once as an action and once as a derived action. Sequence jumps here don't mean loss [MN].
Left and right stay physical directions on either wrist [CB].

### Model scores (Ours)

**3** is a row of float32 little-endian scores, **7** optional delay in µs [KI], **10** the pipeline. Use the length of **3**, because the count changes.

| Pipeline | Meaning | Scores seen |
|---|---|---|
| 1 | Wake, or active on newer firmware? | 3 [KB, HD, II] |
| 2 | Active | 9 at 64 a second (**Ours**, also CB); 4 [HD] |
| 3 | Handwriting text | 100 |
| 10, 13 | Cascade classifiers | Schema [HD] |

Order of the nine [CB]: index press, index release, middle press, middle release, thumb tap, thumb up, thumb down, thumb in, thumb
out. CB matched all but thumb tap to real gestures. On a right wrist "in" was left and "out" was right.

## 10. Settings (ConfigReq)

Send field 5. Empty reads everything. Otherwise it writes the fields you include; read back afterwards to check. The reply's
field 6 holds the settings.

| Field | Meaning | Status |
|---|---|---|
| 1, 2 | Motion and EMG sample rates? (128, 2048) | Others [KL] |
| 6 ⚠ | Device state: 1 standby, 2 active, 4 handwriting | Writing 2 is Ours |
| 7 | {1 = 3}? | Others [KL] |
| 9 ⚠ | Mode: 0 default, 4 no data collection, 5 handwriting collection; 3 was refused | Others; number from II, values from HD |
| 10 ⚠ | Left-handed: 0 right, 1 left | Reading is Ours; writing Others [CB] |
| 11 | Vibration setting; 3 seen | Others [II, KL] |
| 13, 21 ⚠ | Standby settings, names unknown. Handwriting sets both to 0 | Others [BC, BA] |
| 15 to 20 | Six floats, all 0 | Others [KL] |
| 22 to 25 | 60, then three flags | Others [KL] |
| 40, 41 | Accelerometer and gyro: rate, scale, range, calibration | Others [KL] |
| 42 | EMG: **1** rate, **2** channels, **4** bits, **5** batch, **10** encoding | Ours: 2048, 8, 16, 16, 0 |
| 43 | Three flags | Others [KL] |
| 46 | Model: **1** downsample window, **2** stride, **3** pipeline, **4** normalized, **5** number of scores | Others [CB] |

HD also names `emgSensorState` and `dataCollectionModeEnabled` ⚠, without field numbers. Writing a different EMG sample rate
returned an error and changed nothing [II].

**What our code writes:** only device state 2 (active), on each connection. Without it a band can stay in standby and send motion
but no gestures [BC].

## 11. Named settings (Uniband)

Request field 14, reply field 14. Status: **Others** [KI, LU, KB]; names from II.

| Action | Send | Reply |
|---|---|---|
| Count | **1** {1: 2} | **1** {1: count} |
| Describe | **2** {1: 2, 2: id} | **2** {3: name, 4: id}. Some ids never answer |
| Read | **3** {1: id, 2: 0} | **3** {1: id, 2: 0, 3: code, 8: {1: yes/no} or 11: {1: choice}} |
| Write ⚠ | **3** {1: id, 2: 1, 7: {1: yes/no} or 10: {1: choice}} | **3** {1: id, 2: 1, 3: code} |

The first **1** in count and describe is an access level: 0 public, 1 production, 2 internal. The projects above send 2. Code 0
is success; protobuf may leave out a zero.

**Ids change between firmware versions** (`data-collection` was 7, 27 and 28). Look a setting up by name every time. One of them,
`settings-reset`, wipes them all [LU]. Names seen: `data-collection`, `data-collection-model`, `haptics`, `trigger-haptics`,
`stream_in_standby`, `auto-standby-timeout-secs`, `standby-gesture`, `wake-gesture`, `middle-wake-enabled`, `keep-alive` [KB].

## 12. Vibration

Request field 17:

| Field | Meaning | Status |
|---|---|---|
| 1 | Vibrate: **1** duration, **2** frequency (float), **3** strength 0 to 255 | 1 and 3 Ours |
| 2 | Play pattern: **1** id. 1 turns the band's own gesture buzz on, 2 turns it off | Others [BC, II] |
| 3 | Stop, empty | Others [KB] |
| 4 | Custom pattern: **1** {1 name, 2 segments {1 duration, 2 strength}}, **2** play now | Accepted, but nobody felt it [II] |

Reply field 18: **1** code (0 success, 1 internal error, 2 no memory, 3 unsupported, 4 unknown), then one empty field per kind.
Our band sends field 18 empty with result 1.

Duration is milliseconds in BC and VI; KB and II leave the unit open. Strength above 255 felt no stronger [KB].

## 13. Handwriting

Status: **Others**; we haven't tried it. It needs a `hw_` model in the device info.

**Two ways to turn it on:**

| | By named settings [KI, LU, KB] | By device state [BC] |
|---|---|---|
| On | Streams 4, 22, 23 on; save both settings; `data-collection` = 1, `data-collection-model` = 5 | Settings **6** = 4, **13** = 0, **21** = 0; stream 4 on |
| Off ⚠ | Write the saved values back, read them, then streams off | **6** = 2, and put **13** and **21** back [BA]; stream 4 off |
| Caution | The normal model was 2 on some bands and 4 on KB's, so never assume it | Refused on build `770435744` [II] |

**Output:** model scores with pipeline 3 and 100 values. They are natural-log probabilities whose exponentials add up to 1.

| Index | Meaning | Index | Meaning |
|---|---|---|---|
| 0 to 25 | a to z | 94 | backspace |
| 26 to 51 | A to Z | 95 | new line |
| 52 to 61 | 0 to 9 | 96 | space |
| 62 to 93 | ``!"#$%&'()*+,-./:;<=>?@[\]^_`{\|}~`` | 97 | capital next |
| 87 (`^`) | a pause between letters, not text | 98 | pinch; no text |
| 88 (`_`) | what a drawn space usually gives | 99 | blank |

To decode, take the highest index in each message, merge repeats, then drop 99. BC first subtracts 1.609 from the blank's score, as
Meta's app does.

## 14. Standby

Status: **Others**, tested by KB. Device state 1 stops gestures and their buzz. A middle-finger double tap wakes the band, and the
band does not report that tap. Gyro kept streaming at 128 a second. Device state 2 wakes it from the host.

## 15. Firmware updates

**An update can't be undone, and a bad one could ruin the band. Our code never sends these.** Status: **Others** [BC];
the message names match II and VI.

**Request field 7:** **1** status (empty, read-only), **2** start {1 {1 item, 2 version}, 2 size, 3, 4}, **3** verify {1 {1 item, 2 version}},
**4** commit {1: 0}, **5** abort, **6** install key {1 key id, 2: 0, 3 wrapped key}.

**Reply field 8:** **1** general {1 {1 code}}, **2** status, **3** verify {1 {1 code}}, **4** commit {1 {1 code}, 2 will reboot?}.

| Status field | Meaning |
|---|---|
| 2 | Update protocol version |
| 3 | Firmware: 0 stable, 1 trial, 2 recovery |
| 4 | Updates: 0 unavailable, 1 idle, 2 in progress, 3 ready |
| 5 | Repeated {1 item, 2 version}. Items: 0 running firmware, 1 received firmware, 2 models |
| 6 | Key version |
| 7 | Why unavailable: 1 no Bluetooth, 2 disabled, 3 power, 4 trial running |

Codes: 0 OK, 100 invalid item, 200 no space, 201 power, 202 old version, 203 update in progress, 204 none in progress, 205 wrong state,
206 trial running, 207 key version mismatch, 208 invalid key, 209 key install failed, 300 bad checksum.

**Bulk transfer**, request field 9: **1** {1 MD5, 2 size, 3: 1, 4 transfer id}, **2** chunk {1 transfer id, 2 offset, 3 data, 950 bytes}.
Reply field 10: **1** {1 state, 2 free memory, 3 resume offset}, **2** accepted {1 transfer id, 2 offset}, **3** refused {2 reason}.

Order: status, key if needed, then start, transfer and verify for each file, then commit, all in one connection. Known builds:
`770435744` (factory), `1003366292` (64), `1054928927` (70), and ours, `1107599527`. Package layout is in CB's `docs/firmware-format.md`.
The code and models inside are encrypted, and nobody we read has opened them.

## 16. Other services

Mostly for a band shared with Meta's glasses. Status: **Others** [VI] unless noted.

| Service | Purpose |
|---|---|
| 5 | Link setup |
| 10, 102 | Device list ("manifest") that lets the glasses and band trust each other |
| 20 | File transfer, seen from the glasses [CB] |
| 36 | Identity and ownership |
| 79 (`0x4f`) | Seen opened by the band [KL]; not worked out |
| 150 | Glasses asking the phone to hand over the band |
| 41109 | Bluetooth pairing between band and glasses |
| 52822 | Input: everything in sections 6 to 15 |

## 17. Raw EMG loss

EMG needs about 36 kB/s as it arrives. On our phone 23 to 60% is lost. What we know:

- **The band discards it before encryption.** Record counters stay unbroken (section 2), so nothing goes missing on the way.
- **It goes in blocks.** In a 2-minute EMG recording the first 143 messages were complete. After that almost every surviving run
  was exactly 14 messages. With all streams on, every stream was cut together.
- **Data runs late, then levels off** at about 0.8 s with all streams on. Together this looks like a full queue on the band: the link
  drains it too slowly.
- **The drain rate explains the amount.** Our better runs got 7 messages (1,974 bytes) about every 75 ms, or 26 kB/s. That is 73% of
  what is needed, and those runs lost 23 to 28%.
- **It is not the band skipping Bluetooth slots.** It may skip 4 of 5 in many connections, but runs where it could skip
  none lost just as much. The phone's log also shows no subrating (an agreed "use 1 slot in 5").
- **The phone asks for pieces of at most 251 bytes** (its log: `Limiting MPS to one buffer size - 251`), and the band may send radio
  packets of up to 251 bytes. A full piece with its 4-byte header is 255, so each may need two packets. This is our main suspect,
  **not proven**: we haven't seen the packets yet.

| Who | Link | Result |
|---|---|---|
| Us, build `1107599527` | Android | 23 to 60% lost |
| II, build `770435744` | Linux, BlueZ | 14,860 messages over 120 s, **none lost**; mixed with gestures, 15 to 22% lost |
| KB, newer firmware (pipeline 1) | Mac | 17,777 messages, **none lost**; three 4-minute sessions with motion lost 0, 2 and 0 |
| CB, revision `297b870dc9be+` | Mac | 9%, 23% and 38% lost |

So clean EMG is possible. We don't yet know whether the phone or our newer firmware is the limit. The next tests are in
[STATUS.md](STATUS.md). The combined
EMG and motion stream (flag 17) and the newer stream request are untried.

Meta's iOS app contains a decoder for **compressed** EMG [CB]. Nobody has found how to ask a band for it. Setting **42.10**
(encoding) is an obvious candidate, but that is only a guess.

## 18. Where sources disagree

| Question | Views | What we do |
|---|---|---|
| Orientation order | KI, BC, MN: w, x, y, z. VI: x, y, z, w | w, x, y, z. KI measured it |
| Success code of a reply | VI's constant says 0. II's schema says 1 success, 0 unknown error | 1, seen on our band. 0 is success only inside the vibration reply |
| Message length bits | VI: 14. BC, CB: 15 | 15. No message we've seen is long enough to tell |
| Handwriting rate | HD: about 50 a second. KB, LU: 6.4 a second | Not tested |
| Handwriting symbols | HD first thought they weren't letters. KB, KI, LU and the later BC use the table above | The table |
| Pipeline 1 | HD, II: wake. KB: 3 scores during normal use | Not settled |
| Scheme on newer bands | KB uses 27 for sending; most use 26 | 26. The key rules are the same |
| Standby and motion | KB: gyro continues. Orientation unclear | Not tested |
| Magnetometer | KI: none. VI: decodes one | Not tested |
| Vibration unit | BC, VI: milliseconds. KB, II: unproven | Treated as milliseconds |
| Stream priority | VI: 90. II: only 0 is defined | Not sent |

## 19. Unknown

- The meaning of many settings in section 10, and the request numbers marked `?` in section 6
- Volts per EMG count, electrode positions, and how to get compressed EMG
- What most schema-only streams send, if anything
- Exact meaning of handwriting index 87, and how Meta splits words
- Everything inside the encrypted firmware and models

## 20. Sources

Facts only were taken from projects without an open licence, not code or text.

| Key | Project and version read | Best file |
|---|---|---|
| CB | [callbacked/neural-band-poc](https://github.com/callbacked/neural-band-poc) `a3d217b` | `docs/findings.md`, `gesture-models.md`, `enrollment-flow.md`, `research-report.md` |
| KI | [callbacked/kinesis](https://github.com/callbacked/kinesis) `5c78485` | `docs/cursor-orientation.md`, `Sources/KinesisCore/` |
| BC | [896kb/band-core](https://gitlab.com/896kb/band-core) `4b59393` | `src/session.rs`, `ota.rs`, `handwriting.rs` |
| HD | [896kb/air-gestures](https://gitlab.com/896kb/air-gestures) `6cad0d4` | `docs/hardware-day.md` |
| KB | [kektobiologist/neural-band-poc](https://github.com/kektobiologist/neural-band-poc) `eeb4be5` | `docs/protocol.md`, `haptics.md`, `tap-learning.md` |
| II | [iinsaane/neural-band-poc](https://github.com/iinsaane/neural-band-poc), branch `contrib/native-dashboard`, `223d533` | `instrumentation/wis_commands.py`, `docs/feature-status.md` |
| VI | [macedonga/visor](https://github.com/macedonga/visor) `d5d5230` | `core/protocol/…/Band.kt`, `Header.kt`, `Messages.kt` |
| KL | [ThomasBurgess2000/kinesis-linux](https://github.com/ThomasBurgess2000/kinesis-linux) `ad256b7` | `linux/docs/band-records.md` |
| LU | [beyondlevi/rokid-lumen](https://github.com/beyondlevi/rokid-lumen) `4fe2376` | `rust/band-core/src/model_capture.rs` |
| BA | [Shlok-Bhakta/bandit](https://github.com/Shlok-Bhakta/bandit) `d203899` | `firmware/bandit/src/main.rs` |
| HA | [hariDasu/kinesis](https://github.com/hariDasu/kinesis), branch `feat/newer-firmware`, `9f0e0d6` | `Sources/KinesisCore/BandSession.swift` |
| MN | [Ben-Santana/meta-neural-py](https://github.com/Ben-Santana/meta-neural-py) `4e041d3` | `docs/data-format.md` |
| ZW | [zhuowei/SimStella](https://github.com/zhuowei/SimStella) `5c603b2`, [Starcruiser-mac](https://github.com/zhuowei/Starcruiser-mac) | `atc.proto`, `Datax.swift` |

Also used: [Air Gestures for Android](https://gitlab.com/896kb/air-gestures-android) and
[x3-neural-band](https://github.com/Dun-John/x3-neural-band). Not affiliated with Meta.
