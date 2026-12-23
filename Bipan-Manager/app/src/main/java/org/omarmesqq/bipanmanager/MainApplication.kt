package org.omarmesqq.bipanmanager

import android.annotation.SuppressLint
import android.app.ActivityManager
import android.app.AnrWarningResult
import android.app.Application
import android.content.Intent
import android.content.IntentFilter
import android.os.Build
import android.os.Looper
import android.os.StrictMode
import android.os.StrictMode.ThreadPolicy
import android.os.StrictMode.VmPolicy
import androidx.annotation.RequiresApi
import androidx.core.content.ContextCompat
import com.topjohnwu.superuser.Shell
import org.omarmesqq.bipanmanager.receivers.PackageUpdateReceiver
import org.omarmesqq.bipanmanager.singletons.Darwin
import org.omarmesqq.bipanmanager.singletons.Darwin.jotd
import org.omarmesqq.bipanmanager.singletons.Darwin.jotw
import org.omarmesqq.bipanmanager.utils.handleCrash
import java.util.concurrent.Executors
import java.util.function.Consumer
import kotlin.system.exitProcess

private const val TAG = "MainApplication"

class MainApplication : Application() {
    val appContainer = AppContainer(this)
    var shellInitialized = false
        private set

    private val anrExecutor = Executors.newSingleThreadExecutor { r ->
        Thread(r, "anr-warning").apply { priority = Thread.MAX_PRIORITY }
    }

    @RequiresApi(Build.VERSION_CODES.CINNAMON_BUN)
    private val anrListener = Consumer<AnrWarningResult> { warning ->
        val mainStack = Looper.getMainLooper().thread.stackTrace
            .joinToString("\n") { "    at $it" }

        jotw(
            "ANR warning: id=${warning.anrId} type=${warning.anrType} " +
                    "blocked=${warning.consumedMillis}ms\n$warning\nMain thread:\n$mainStack", TAG
        )
    }


    override fun onCreate() {
        super.onCreate()
        Darwin.init(this)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.CINNAMON_BUN) {
            getSystemService(ActivityManager::class.java)
                .registerAnrWarningListener(anrExecutor, anrListener)
        }

        val previous = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { th, tr ->
            try {
                handleCrash(this, th, tr)
            } finally {
                previous?.uncaughtException(th, tr) ?: exitProcess(10)
            }
        }

        if (BuildConfig.DEBUG) {
            enableStrictMode()
        }

        buildAndGetFirstShell()
        registerPackageAddedReceiver()
    }

    private fun buildAndGetFirstShell(): Shell {
        if (shellInitialized) {
            return appContainer.rootShellRepo.getRootShell()
        }
        Shell.enableVerboseLogging = BuildConfig.DEBUG || BuildConfig.PROFILE
        Shell.setDefaultBuilder(
            Shell.Builder.create()
                .setFlags(Shell.FLAG_MOUNT_MASTER)
                .setTimeout(10)
        )
        shellInitialized = true
        return Shell.getShell()
    }

    private fun registerPackageAddedReceiver() {
        val packageUpdateReceiver = PackageUpdateReceiver()

        val filter = IntentFilter(Intent.ACTION_PACKAGE_ADDED).apply {
            addDataScheme("package")
        }
        ContextCompat.registerReceiver(
            this,
            packageUpdateReceiver,
            filter,
            ContextCompat.RECEIVER_EXPORTED
        )
    }

    override fun onLowMemory() {
        super.onLowMemory()
        jotw("onLowMemory", TAG)
    }

    override fun onTrimMemory(level: Int) {
        super.onTrimMemory(level)

        // Clean up resources that can efficiently and quickly be re-built if the user returns to the app
        if (level >= TRIM_MEMORY_BACKGROUND) {
            jotd("onTrimMemory: on LRU list", TAG)
        }
        // Large allocations with the UI should be released
        else if (level >= TRIM_MEMORY_UI_HIDDEN) {
            jotd("onTrimMemory: no longer showing UI", TAG)
        } else {
            jotw("onTrimMemory: unexpected level: $level", TAG)
        }
    }

    @SuppressLint("NewApi")
    private fun enableStrictMode() {
        StrictMode.setThreadPolicy(
            ThreadPolicy.Builder()
                .detectCustomSlowCalls()
                .detectDiskReads()
                .detectDiskWrites()
                .detectResourceMismatches()
                .detectUnbufferedIo()
                .detectExplicitGc()
                .penaltyLog()
                .build()
        )

        StrictMode.setVmPolicy(
            VmPolicy.Builder()
                .detectContentUriWithoutPermission()
                .detectCredentialProtectedWhileLocked()
                .detectFileUriExposure()
                .detectImplicitDirectBoot()
                .detectIncorrectContextUse()
                .detectLeakedClosableObjects()
                .detectLeakedRegistrationObjects()
                .detectLeakedSqlLiteObjects()
                .permitNonSdkApiUsage() // LeakCanary violates this
                .detectUnsafeIntentLaunch()
                .detectActivityLeaks()
                .detectBlockedBackgroundActivityLaunch()
                .penaltyLog()
                .build()
        )
    }
}