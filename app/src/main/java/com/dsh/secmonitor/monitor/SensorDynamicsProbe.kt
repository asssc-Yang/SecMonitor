package com.dsh.secmonitor.monitor

import android.content.Context
import android.hardware.Sensor
import android.hardware.SensorEvent
import android.hardware.SensorEventListener
import android.hardware.SensorManager
import android.os.Handler
import android.os.HandlerThread
import com.dsh.secmonitor.core.EnvCheckResult
import com.dsh.secmonitor.core.EnvironmentAnalyzers
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * 增强模式专属：动态传感器实时采样探针。
 *
 * 在独立 HandlerThread 上短时采样加速度计与陀螺仪（最多约 650ms 或收齐 10 帧），
 * 结束后立即注销监听并退出线程，用于识别虚拟化环境的「无回调」或「多帧完全静止零抖动」特征。
 */
object SensorDynamicsProbe {

    private const val TARGET_SAMPLES = 10
    private const val MAX_WAIT_MS = 650L

    fun sample(context: Context): EnvCheckResult {
        val manager = try {
            context.getSystemService(Context.SENSOR_SERVICE) as? SensorManager
        } catch (_: Throwable) {
            null
        }
        val accel = manager?.getDefaultSensor(Sensor.TYPE_ACCELEROMETER)
        val gyro = manager?.getDefaultSensor(Sensor.TYPE_GYROSCOPE)
        val hasAccel = accel != null
        val hasGyro = gyro != null
        if (manager == null || (!hasAccel && !hasGyro)) {
            return EnvironmentAnalyzers.assessSensorDynamics(
                accelSamples = emptyList(),
                gyroSamples = emptyList(),
                hasAccelSensor = hasAccel,
                hasGyroSensor = hasGyro
            )
        }

        val accelSamples = Collections.synchronizedList(ArrayList<FloatArray>())
        val gyroSamples = Collections.synchronizedList(ArrayList<FloatArray>())
        val latch = CountDownLatch(1)

        val thread = HandlerThread("secmonitor-sensor-probe")
        thread.start()
        val handler = Handler(thread.looper)

        val listener = object : SensorEventListener {
            override fun onSensorChanged(event: SensorEvent) {
                val values = event.values?.clone() ?: return
                if (event.sensor.type == Sensor.TYPE_ACCELEROMETER && accelSamples.size < TARGET_SAMPLES) {
                    accelSamples.add(values)
                } else if (event.sensor.type == Sensor.TYPE_GYROSCOPE && gyroSamples.size < TARGET_SAMPLES) {
                    gyroSamples.add(values)
                }
                val accelDone = !hasAccel || accelSamples.size >= TARGET_SAMPLES
                val gyroDone = !hasGyro || gyroSamples.size >= TARGET_SAMPLES
                if (accelDone && gyroDone) {
                    latch.countDown()
                }
            }

            override fun onAccuracyChanged(sensor: Sensor?, accuracy: Int) = Unit
        }

        try {
            if (accel != null) {
                manager.registerListener(listener, accel, SensorManager.SENSOR_DELAY_GAME, handler)
            }
            if (gyro != null) {
                manager.registerListener(listener, gyro, SensorManager.SENSOR_DELAY_GAME, handler)
            }
            latch.await(MAX_WAIT_MS, TimeUnit.MILLISECONDS)
        } catch (_: Throwable) {
        } finally {
            runCatching { manager.unregisterListener(listener) }
            runCatching { thread.quitSafely() }
        }

        return EnvironmentAnalyzers.assessSensorDynamics(
            accelSamples = ArrayList(accelSamples),
            gyroSamples = ArrayList(gyroSamples),
            hasAccelSensor = hasAccel,
            hasGyroSensor = hasGyro
        )
    }
}
