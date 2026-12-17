package com.neuralbandble.bridge

import android.Manifest
import android.app.Activity
import android.graphics.Typeface
import android.os.Bundle
import android.view.WindowInsets
import android.view.WindowManager
import android.widget.ScrollView
import android.widget.TextView

/** Status and log only: the PC drives everything. Keep it on screen while streaming. */
class MainActivity : Activity() {
    private lateinit var text: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        text = TextView(this).apply {
            typeface = Typeface.MONOSPACE
            textSize = 13f
            setPadding(40, 40, 40, 40)
        }
        setContentView(ScrollView(this).apply {
            addView(text)
            setOnApplyWindowInsetsListener { view, insets ->
                val bars = insets.getInsets(WindowInsets.Type.systemBars())
                view.setPadding(bars.left, bars.top, bars.right, bars.bottom)
                insets
            }
        })
        requestPermissions(arrayOf(Manifest.permission.BLUETOOTH_SCAN, Manifest.permission.BLUETOOTH_CONNECT), 1)
        BandBridge.start(applicationContext)
    }

    override fun onStart() {
        super.onStart()
        BandBridge.onChange = ::render
        render()
    }

    override fun onStop() {
        BandBridge.onChange = null
        super.onStop()
    }

    private fun render() {
        text.text = "Band Bridge\n\nstate: ${BandBridge.state}\nreceived: ${BandBridge.bytesIn / 1024} KB\n\n${BandBridge.logText()}"
    }
}
