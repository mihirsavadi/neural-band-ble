package com.neuralbandble.bridge

import android.annotation.SuppressLint
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.BluetoothSocket
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.Context
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import org.json.JSONObject
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.UUID
import java.util.concurrent.Executors
import kotlin.concurrent.thread

/**
 * A byte pipe between one TCP client on loopback and the band's L2CAP channel.
 * Everything on that channel is encrypted end to end between the band and the PC: this app
 * holds no key and understands nothing it carries.
 *
 * TCP messages, both ways: [type u8][length u32be][payload]. Type 1 is channel bytes, type 2
 * is JSON: {"cmd":"connect"|"disconnect"} in, {"state":…,"detail":…} and {"rssi":dBm} out.
 * "connect" may carry "priority" (a BluetoothGatt.CONNECTION_PRIORITY_* value) and "phy" (1 or
 * 2) to compare link settings; the defaults are the fastest.
 *
 * Bluetooth state is touched on the main thread only; [attempt] drops callbacks and threads
 * of an earlier connection.
 */
@SuppressLint("MissingPermission")
object BandBridge {
    const val PORT = 8444
    private const val DATA = 1
    private const val JSON = 2
    private const val MAX_MESSAGE = 1 shl 20
    private const val CONNECT_MS = 25_000L
    /** Right after a channel closes the band refuses a new one for a moment. */
    private const val SETTLE_MS = 2000L
    private val SERVICE: UUID = UUID.fromString("0000feb8-0000-1000-8000-00805f9b34fb")
    private val PSM: UUID = UUID.fromString("2d41da7c-82b6-42aa-b34e-e2e01df8cc1a")

    private val main = Handler(Looper.getMainLooper())
    private lateinit var context: Context
    private var started = false

    @Volatile private var client: Socket? = null
    private var clientOut: DataOutputStream? = null
    private val outLock = Any()
    /** Android forbids socket writes on the main thread, even to loopback. */
    private val statusSender = Executors.newSingleThreadExecutor { Thread(it, "status").apply { isDaemon = true } }

    @Volatile private var attempt = 0
    @Volatile private var channel: BluetoothSocket? = null
    private var gatt: BluetoothGatt? = null
    private var scan: ScanCallback? = null
    private var priority = BluetoothGatt.CONNECTION_PRIORITY_HIGH
    private var phy = BluetoothDevice.PHY_LE_2M
    @Volatile private var closedAt = -SETTLE_MS

    @Volatile var state = "idle"
        private set
    @Volatile var bytesIn = 0L
        private set
    private val lines = ArrayDeque<String>()
    var onChange: (() -> Unit)? = null

    private val adapter get() = context.getSystemService(BluetoothManager::class.java).adapter

    fun start(appContext: Context) {
        if (started) return
        started = true
        context = appContext
        thread(name = "tcp-server", isDaemon = true) { serve() }
    }

    fun logText(): String = synchronized(lines) { lines.joinToString("\n") }

    private fun log(line: String) {
        synchronized(lines) {
            lines.addLast(line)
            while (lines.size > 60) lines.removeFirst()
        }
        main.post { onChange?.invoke() }
    }

    private fun report(newState: String, detail: String = "") {
        state = newState
        log(if (detail.isEmpty()) newState else "$newState: $detail")
        val message = JSONObject().put("state", newState).put("detail", detail).toString().toByteArray()
        statusSender.execute { send(JSON, message) }
    }

    // ------------------------------------------------------------------ TCP

    private fun serve() {
        val server = try {
            ServerSocket(PORT, 1, InetAddress.getByName("127.0.0.1"))
        } catch (e: Exception) {
            log("could not listen on $PORT: ${e.message}")
            started = false
            return
        }
        log("waiting for the PC on port $PORT")
        while (true) {
            val socket = server.accept()
            try {
                socket.tcpNoDelay = true
                synchronized(outLock) { clientOut = DataOutputStream(socket.getOutputStream()) }
                client = socket
                log("PC connected")
                read(DataInputStream(socket.getInputStream().buffered()))
            } catch (e: Exception) {
                log("PC link: ${e.message ?: "closed"}")
            } finally {
                synchronized(outLock) { clientOut = null }
                client = null
                runCatching { socket.close() }
                main.post { disconnect() }
                log("PC disconnected")
            }
        }
    }

    private fun read(input: DataInputStream) {
        while (true) {
            val type = input.read()
            if (type < 0) return
            val size = input.readInt()
            require(size in 0..MAX_MESSAGE) { "bad message size" }
            val payload = ByteArray(size).also(input::readFully)
            when (type) {
                DATA -> channel?.outputStream?.write(payload)
                JSON -> {
                    val command = JSONObject(String(payload))
                    when (command.optString("cmd")) {
                        "connect" -> main.post {
                            priority = command.optInt("priority", BluetoothGatt.CONNECTION_PRIORITY_HIGH)
                            phy = command.optInt("phy", BluetoothDevice.PHY_LE_2M)
                            connect()
                        }
                        "disconnect" -> main.post { disconnect() }
                    }
                }
            }
        }
    }

    private fun send(type: Int, payload: ByteArray, count: Int = payload.size) {
        synchronized(outLock) {
            val out = clientOut ?: return
            try {
                out.writeByte(type)
                out.writeInt(count)
                out.write(payload, 0, count)
                out.flush()
            } catch (e: Exception) {
                log("sending to the PC failed: $e")
                runCatching { client?.close() }
            }
        }
    }

    // ------------------------------------------------------------ Bluetooth

    private fun connect() {
        teardown()
        val mine = attempt
        val scanner = try {
            adapter?.takeIf { it.isEnabled }?.bluetoothLeScanner ?: return report("error", "Bluetooth is off")
        } catch (_: SecurityException) {
            return report("error", "open Band Bridge on the phone and allow Nearby devices")
        }
        try {
            val bonded = adapter.bondedDevices.filter { isBand(it.name) }
            if (bonded.size > 1) log("several paired bands; using ${bonded[0].name}")
            if (bonded.isNotEmpty()) return open(bonded[0], mine)
            report("scanning", "not paired with this phone yet: hold the band's button 3 s until it flashes")
            val callback = object : ScanCallback() {
                override fun onScanResult(type: Int, result: ScanResult) {
                    main.post {
                        if (mine != attempt || gatt != null) return@post
                        if (!isBand(result.scanRecord?.deviceName ?: result.device.name)) return@post
                        stopScan()
                        open(result.device, mine)
                    }
                }

                override fun onScanFailed(code: Int) {
                    main.post { if (mine == attempt) fail("scan failed ($code)") }
                }
            }
            scan = callback
            scanner.startScan(null, ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY).build(), callback)
        } catch (_: SecurityException) {
            fail("open Band Bridge on the phone and allow Nearby devices")
        }
    }

    private fun isBand(name: String?) = name?.startsWith("meta band", ignoreCase = true) == true

    private fun open(device: BluetoothDevice, mine: Int) {
        report("connecting", device.name ?: "band")
        gatt = device.connectGatt(context, false, callback(mine), BluetoothDevice.TRANSPORT_LE)
        main.postDelayed({
            if (mine == attempt && channel == null) {
                fail("no answer. Is the band awake and nearby, and Air Gestures disconnected from it?")
            }
        }, CONNECT_MS)
    }

    private fun callback(mine: Int) = object : BluetoothGattCallback() {
        private fun step(block: () -> Unit) = main.post { if (mine == attempt) block() }

        override fun onConnectionStateChange(gatt: BluetoothGatt, status: Int, newState: Int) {
            step {
                if (newState == BluetoothProfile.STATE_CONNECTED) {
                    // Raw EMG is about 33 kB/s before overhead: ask for the fastest link.
                    gatt.requestConnectionPriority(priority)
                    val mask = if (phy == BluetoothDevice.PHY_LE_1M) BluetoothDevice.PHY_LE_1M_MASK else BluetoothDevice.PHY_LE_2M_MASK
                    gatt.setPreferredPhy(mask, mask, BluetoothDevice.PHY_OPTION_NO_PREFERRED)
                    pollRssi(gatt, mine)
                    gatt.discoverServices()
                } else if (newState == BluetoothProfile.STATE_DISCONNECTED) {
                    fail("the band disconnected (status $status)")
                }
            }
        }

        override fun onReadRemoteRssi(gatt: BluetoothGatt, rssi: Int, status: Int) {
            if (mine != attempt || status != BluetoothGatt.GATT_SUCCESS) return
            statusSender.execute { send(JSON, JSONObject().put("rssi", rssi).toString().toByteArray()) }
        }

        override fun onServicesDiscovered(gatt: BluetoothGatt, status: Int) {
            step {
                val characteristic = gatt.getService(SERVICE)?.getCharacteristic(PSM)
                    ?: return@step fail("this device has no Neural Band service")
                log("reading the channel number; accept a Bluetooth pairing request if one shows")
                gatt.readCharacteristic(characteristic)
            }
        }

        override fun onCharacteristicRead(
            gatt: BluetoothGatt, characteristic: BluetoothGattCharacteristic, value: ByteArray, status: Int,
        ) {
            step {
                if (status != BluetoothGatt.GATT_SUCCESS || value.size != 2) {
                    return@step fail("reading the channel number failed (status $status)")
                }
                val psm = (value[0].toInt() and 0xff) or ((value[1].toInt() and 0xff) shl 8)
                thread(name = "band-channel", isDaemon = true) { pump(gatt.device, psm, mine) }
            }
        }
    }

    private fun pollRssi(gatt: BluetoothGatt, mine: Int) {
        if (mine != attempt) return
        gatt.readRemoteRssi()
        main.postDelayed({ pollRssi(gatt, mine) }, 5000)
    }

    private fun pump(device: BluetoothDevice, psm: Int, mine: Int) {
        val settle = closedAt + SETTLE_MS - SystemClock.elapsedRealtime()
        if (settle > 0) SystemClock.sleep(settle)
        var socket: BluetoothSocket? = null
        val why = try {
            if (mine != attempt) return
            socket = device.createInsecureL2capChannel(psm)
            socket.connect()
            if (mine != attempt) return
            channel = socket
            bytesIn = 0
            report("open", "${device.name}, PSM $psm")
            val input = socket.inputStream
            val buffer = ByteArray(16384)
            while (mine == attempt) {
                val count = input.read(buffer)
                if (count < 0) break
                send(DATA, buffer, count)
                bytesIn += count
            }
            "the band closed the channel"
        } catch (e: Exception) {
            e.message ?: e.javaClass.simpleName
        } finally {
            runCatching { socket?.close() }
            closedAt = SystemClock.elapsedRealtime()
        }
        main.post { if (mine == attempt) fail(why) }
    }

    private fun fail(why: String) {
        val wasOpen = channel != null
        teardown()
        report(if (wasOpen) "closed" else "error", why)
    }

    private fun disconnect() {
        if (gatt == null && scan == null && channel == null) return
        teardown()
        report("closed", "disconnected")
    }

    private fun stopScan() {
        scan?.let { callback -> runCatching { adapter?.bluetoothLeScanner?.stopScan(callback) } }
        scan = null
    }

    private fun teardown() {
        attempt++
        stopScan()
        runCatching { channel?.close() }
        channel = null
        runCatching { gatt?.disconnect() }
        runCatching { gatt?.close() }
        gatt = null
    }
}
