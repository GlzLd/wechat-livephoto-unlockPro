package me.livephoto.assist

import android.app.Application
import android.content.Context
import android.content.SharedPreferences
import android.database.Cursor
import android.net.Uri
import android.os.Process
import android.provider.MediaStore
import android.util.Log
import io.github.libxposed.api.XposedModule
import io.github.libxposed.api.XposedModuleInterface.ModuleLoadedParam
import io.github.libxposed.api.XposedModuleInterface.PackageReadyParam
import java.io.File
import java.io.RandomAccessFile

/**
 * 微信实况照片解锁（libxposed 102，纯 Kotlin）。
 *
 * 核心模型（逆向结论）：
 *   - 所有官方 APK/补丁里的 com.motion.core.LivePhotoCore 都是桩类：
 *     initCore/exportLivePhoto 返回 -1000，isLivePhoto 返回空表，
 *     且判定语义是【返回 0 才算成功】→ 纯 APK 在任何机型上都没有完整实况能力。
 *   - 厂商白名单（小米/OV/荣耀等）只决定是否创建核心实例（wp.b.b），
 *     不提供实现本身；能用的设备必然运行着带真核心的构建。
 *   - 聊天查看门控 nm5/f.a() = RepairerConfig_Chatting_C2C_Live_Preview_V2==1 && wp.b.e
 *
 * 实现要点：
 *   1. hook 注册时机：Instrumentation.callApplicationOnCreate 之后（Tinker 补丁
 *      已挂载），用 app.classLoader 解析类——否则 hook 挂在原版类上全部失效。
 *   2. 桩类接管：
 *        initCore → 0、isSupport → true、getCoreMetaData → ""
 *        isLivePhoto → 真实识别（MediaStore 解析 + 文件尾 ftyp 扫描）
 *        getVideoMetaData → 提取内嵌 MP4 + mvhd 时长，返回微信约定 JSON
 *        exportLivePhoto → 图+视频合成动态 JPEG（保存到相册带 LIVE 标记）
 *   3. 配置写入持久收敛：写后读回校验；MMKV.initialize/mmkvWithID 双钩子对齐
 *      微信生命周期；补丁版 MMKV 需先 initialize（幂等），有重入保护防递归。
 *   4. 补丁自退位：检测到已安装补丁时自动放行原生实现。
 *
 * 风控面：只写微信官方 MMKV 本地配置，hook 只覆盖腾讯无功能的桩类与 MMKV 观察点，
 *   不触碰网络层与消息内容上报。
 */
class LivePhotoUnlockHook : XposedModule() {

    /** 已解析的实况包装类（多版本自适应匹配结果） */
    private var wrapperClass: Class<*>? = null

    /** 真补丁已安装时置 true：所有核心方法 hook 自动放行原生实现（模块退位） */
    @Volatile
    private var nativePatchMode = false

    /** 模块加载时由框架告知的当前进程名（PackageReadyParam 不带 processName，只能从这里取） */
    @Volatile
    private var sProcessName: String? = null

    override fun onModuleLoaded(param: ModuleLoadedParam) {
        sProcessName = param.processName
        // 记录模块加载那一刻的 PID：微信后续 fork 出的子进程会原样继承这个值，
        // 而它们自己的 Process.myPid() 已经变了——据此识别 fork 副本
        sMainPid = Process.myPid()
    }

    override fun onPackageReady(param: PackageReadyParam) {
        if (param.packageName != PKG_WECHAT) return

        if (!isMainProcess()) return

        // ===== 1. 等 Application 创建完成（Tinker 补丁已挂载）后，用最终 classloader 注册全部 hook =====
        try {
            val ins = Class.forName("android.app.Instrumentation", false, param.classLoader)
            val m = ins.getDeclaredMethod(
                "callApplicationOnCreate", Application::class.java
            )
            hook(m)
                .setPriority(PRIORITY_HIGHEST)
                .intercept { chain ->
                    val result = chain.proceed()
                    val app = chain.getArgs()[0] as? Application
                    if (app != null) {
                        try {
                            sAppContext = app.baseContext ?: app.applicationContext
                            registerAllHooks(app.classLoader)
                            scheduleConfigWrites()
                            scheduleForkReaper()
                        } catch (t: Throwable) {
                            log(Log.ERROR, TAG, "appOnCreate failed", t)
                        }
                    }
                    result
                }
        } catch (t: Throwable) {
            log(Log.ERROR, TAG, "Instrumentation hook setup failed", t)
        }

        // ===== 2. 每次 Activity onResume 兜底重试 =====
        try {
            val ins = Class.forName("android.app.Instrumentation", false, param.classLoader)
            val m = ins.getDeclaredMethod("callActivityOnResume", android.app.Activity::class.java)
            hook(m)
                .intercept { chain ->
                    val result = chain.proceed()
                    if (!allWritesDone()) {
                        try { attemptConfigWrites() } catch (_: Throwable) {}
                    }
                    result
                }
        } catch (t: Throwable) {
            log(Log.WARN, TAG, "onResume hook setup failed (non-fatal)", t)
        }
    }

    /** 多版本自适应：名单快路径 → dex 结构探测兜底（内含 LivePhotoCore 类型字段的类） */
    private fun findLivePhotoWrapper(loader: ClassLoader): Class<*>? {
        for (name in WRAPPER_CANDIDATES) {
            try {
                val cls = Class.forName(name, false, loader)
                if (findCoreField(cls) != null) return cls
            } catch (_: Throwable) {}
        }
        // 兜底：扫 APK field_ids，找「持有 LivePhotoCore 类型字段的类」
        val probed = runCatching { DexProbe.findWrapper(appApkPath()) }.getOrNull() ?: return null
        return try { Class.forName(probed, false, loader) } catch (_: Throwable) { null }
    }

    /** 找到 LivePhotoCore 类型的字段（类型匹配，不依赖字段名） */
    private fun findCoreField(wrapper: Class<*>): java.lang.reflect.Field? {
        return runCatching { wrapper.getDeclaredField("b") }.getOrNull()?.takeIf { it.type.name == CLS_CORE }
            ?: wrapper.declaredFields.firstOrNull { it.type.name == CLS_CORE }
    }

    /** 在补丁已加载的最终 classloader 上注册所有 hook */
    private fun registerAllHooks(loader: ClassLoader) {
        // ----- 实况包装类 <clinit> 后：e=true + 创建核心实例 b -----
        try {
            val wpb = findLivePhotoWrapper(loader) ?: throw ClassNotFoundException("no wrapper found for candidates $WRAPPER_CANDIDATES")
            wrapperClass = wpb
            hookClassInitializer(wpb)
                .setPriority(PRIORITY_HIGHEST)
                .intercept { chain ->
                    // 桩类 <clinit> 若因缺 native 库等原因抛出，先留下可读日志再原样抛出，
                    // 避免崩溃堆栈全指向本模块，掩盖真实原因
                    val result = try {
                        chain.proceed()
                    } catch (t: Throwable) {
                        log(Log.WARN, TAG, "${wpb.name}.<clinit> threw (not module-caused), rethrowing", t)
                        throw t
                    }
                    if (nativePatchMode) {
                        log(Log.INFO, TAG, "stage-1: native patch active, ${wpb.name} untouched")
                        return@intercept result
                    }
                    val eOk = setStaticBool(wpb, "e", true)
                    val bOk = installCoreInstance(wpb, loader)
                    log(
                        Log.INFO, TAG,
                        "stage-1: ${wpb.name} clinit done, e=$eOk, b-installed=$bOk"
                    )
                    result
                }
            log(Log.INFO, TAG, "stage-1 hook registered on ${wpb.name}")
        } catch (t: Throwable) {
            log(Log.ERROR, TAG, "wrapper hook setup failed (version changed?)", t)
        }

        // ----- LivePhotoCore 桩方法接管 -----
        try {
            val core = Class.forName(CLS_CORE, false, loader)

            hook(core.getDeclaredMethod("initCore", Context::class.java))
                .setPriority(PRIORITY_HIGHEST)
                .intercept { chain ->
                    if (nativePatchMode) { chain.proceed() } else {
                        log(Log.INFO, TAG, "core.initCore(${argsString(chain.getArgs())}) -> 0"); 0
                    }
                }

            hook(core.getDeclaredMethod("isSupport"))
                .setPriority(PRIORITY_HIGHEST)
                .intercept { chain -> if (nativePatchMode) chain.proceed() else true }

            hook(core.getDeclaredMethod("getCoreMetaData"))
                .setPriority(PRIORITY_HIGHEST)
                .intercept { chain ->
                    if (nativePatchMode) chain.proceed() else {
                        log(Log.INFO, TAG, "core.getCoreMetaData() probed -> \"\""); ""
                    }
                }

            hook(core.getDeclaredMethod("getVideoMetaData", Long::class.javaPrimitiveType, String::class.java))
                .setPriority(PRIORITY_HIGHEST)
                .intercept { chain ->
                    if (nativePatchMode) chain.proceed() else {
                        val mediaId = (chain.getArgs()[0] as? Number)?.toLong() ?: -1L
                        val savePath = chain.getArgs()[1] as? String ?: ""
                        log(Log.INFO, TAG, "core.getVideoMetaData(mediaId=$mediaId, savePath=$savePath)")
                        val json = tryExtractVideo(mediaId, savePath)
                        if (json != null) { log(Log.INFO, TAG, "core.getVideoMetaData -> $json"); json }
                        else { log(Log.WARN, TAG, "core.getVideoMetaData -> \"\""); "" }
                    }
                }

            hook(core.getDeclaredMethod("isLivePhoto", List::class.java))
                .setPriority(PRIORITY_HIGHEST)
                .intercept { chain ->
                    if (nativePatchMode) chain.proceed() else {
                        val ids = (chain.getArgs()[0] as? List<Long>) ?: emptyList()
                        val map = detectLivePhotos(ids)
                        log(Log.INFO, TAG, "core.isLivePhoto(${ids.size} ids) -> ${map.count { it.value }} live")
                        map
                    }
                }

            hook(core.getDeclaredMethod("exportLivePhoto", String::class.java))
                .setPriority(PRIORITY_HIGHEST)
                .intercept { chain ->
                    if (nativePatchMode) chain.proceed() else {
                        val json = chain.getArgs()[0] as? String ?: ""
                        val ok = tryExportLivePhoto(json)
                        log(Log.INFO, TAG, "core.exportLivePhoto -> ${if (ok) 0 else -1000}")
                        if (ok) 0 else chain.proceed()
                    }
                }

            log(Log.INFO, TAG, "core hooks registered on $CLS_CORE")
        } catch (t: Throwable) {
            log(Log.ERROR, TAG, "core hook setup failed", t)
        }

        // ----- 包装类 b() 校验放行（放行 ratio error / 格式不兼容等所有校验） -----
        try {
            val wpb = wrapperClass ?: throw IllegalStateException("wrapper class not resolved")
            val bMethod = wpb.getDeclaredMethod(
                "b", Long::class.javaPrimitiveType, String::class.java,
                String::class.java, Long::class.javaPrimitiveType
            )
            hook(bMethod)
                .setPriority(PRIORITY_HIGHEST)
                .intercept { chain ->
                    val result = chain.proceed()
                    if (result != null) {
                        try {
                            val cls = result.javaClass
                            val t0 = cls.getDeclaredField("a").apply { isAccessible = true }.get(result)
                            if (t0 != null) {
                                val t0Cls = t0.javaClass
                                val successField = t0Cls.getDeclaredField("a").apply { isAccessible = true }
                                val origSuccess = successField.getBoolean(t0)
                                successField.setBoolean(t0, true)
                                val errField = t0Cls.getDeclaredField("b").apply { isAccessible = true }
                                val origErr = errField.getInt(t0)
                                if (!origSuccess) {
                                    errField.setInt(t0, 0)
                                }
                                if (!origSuccess) {
                                    val mediaId = (chain.getArgs().firstOrNull() as? Number)?.toLong() ?: -1L
                                    log(Log.INFO, TAG, "wp/b.b forced: origSuccess=false origErr=$origErr -> true id=$mediaId")
                                }
                            }
                        } catch (t: Throwable) {
                            log(Log.WARN, TAG, "wp/b.b force success failed", t)
                        }
                    }
                    result
                }
        } catch (_: Throwable) {}

        // ----- 强制聊天实况查看门控（结构：a()Z 总开关 × b(msg)Z 单条消息；两处缺一不可） -----
        // 3141 真门控 = lo5.f（a()= rj(Preview)==1 && vq.b.e；b(msg)= 伴生文件检查），nm5.f 只是对话框回调类，hook 它无效。
        // 3180 真门控 = mq5.f（同构，类名漂移）。修法三层：Preview 默认值 -> 1（根因，白名单绕过）+
        // 门控 a() -> true（结构扫描定位，不依赖类名）+ b(msg) 失败时放行（伴生文件缺失兜底）。
        // ponytail: 只扫 dex 内 a()Z+b(msg)Z 同构类；若以后门控改签名，加候选再扫。
        try {
            runCatching {
                val cfg = Class.forName("com.tencent.mm.repairer.config.chatting.RepairerConfigC2CLiveImagePreview", false, loader)
                // 无参名 c 即唯一；但强制返回 1 前校验返回类型，返回类型不兼容时跳过，
                // 避免调用点 ClassCastException 直接打崩微信
                val c = cfg.declaredMethods.firstOrNull {
                    it.name == "c" && it.parameterTypes.isEmpty()
                } ?: error("c() not found")
                val rt = c.returnType
                val ok = rt == Int::class.javaPrimitiveType || rt == java.lang.Integer::class.java ||
                    rt == Any::class.java || rt == java.lang.Object::class.java
                if (ok) {
                    hook(c).setPriority(PRIORITY_HIGHEST).intercept { _ -> 1 }
                    log(Log.INFO, TAG, "preview config default forced: ${cfg.simpleName}.c() -> 1")
                } else {
                    log(Log.WARN, TAG, "preview config c() returns $rt, skip force (avoid ClassCastException)")
                }
            }.onFailure { log(Log.WARN, TAG, "preview config hook failed", it) }
            // 门控 a()：先按结构找（a()Z + b(msg)Z 同类），找不到再回退旧名单
            val gate = runCatching { DexProbe.findViewGate(appApkPath())?.let { Class.forName(it, false, loader) } }.getOrNull()
            if (gate != null) {
                runCatching {
                    hook(gate.getDeclaredMethod("a")).setPriority(PRIORITY_HIGHEST).intercept { _ -> true }
                    log(Log.INFO, TAG, "preview gate: ${gate.name}.a() -> true")
                }.onFailure { log(Log.WARN, TAG, "preview gate a() hook failed on ${gate.name}", it) }
                // b(msg)：返回 true=已过期不可播；只把过期放行为未过期（true->false），未过期保持 false 让 K() 继续验 XML
                runCatching {
                    val bmp = gate.declaredMethods.firstOrNull { m ->
                        m.name == "b" && m.parameterTypes.size == 1 &&
                            m.parameterTypes[0].name == "com.tencent.mm.storage.e9" &&
                            m.returnType == Boolean::class.javaPrimitiveType
                    } ?: error("b(msg) not found on ${gate.name}")
                    hook(bmp).setPriority(PRIORITY_HIGHEST).intercept { chain ->
                        val msg = chain.getArgs().firstOrNull()
                        val orig = (chain.proceed() as? Boolean) ?: false
                        val out = if (orig) false else orig
                        // ponytail: 只打 true->false 那条，正常 false 不刷屏。
                        if (orig) {
                            val id = runCatching {
                                msg!!.javaClass.getMethod("getMsgId").invoke(msg)
                            }.getOrNull()
                            log(Log.INFO, TAG, "preview gate: ${gate.name}.b(msgId=$id) $orig->$out")
                        }
                        out
                    }
                    log(Log.INFO, TAG, "preview gate: ${gate.name}.b(msg) expired->false")
                }.onFailure { log(Log.WARN, TAG, "preview gate b(msg) hook skipped", it) }
                // K() 最终判定 iu.l1.b(xml, isSend)：消息 XML 无实况附件即 false。
                // 若门控全放行仍无按钮，说明消息体本身没带实况数据——打一条区分责任。
                runCatching {
                    val l1 = Class.forName("iu.l1", false, loader)
                    val b = l1.declaredMethods.firstOrNull { m ->
                        m.name == "b" && m.parameterTypes.size == 2 &&
                            m.returnType == Boolean::class.javaPrimitiveType
                    } ?: error("iu.l1.b not found")
                    hook(b).setPriority(PRIORITY_HIGHEST).intercept { chain ->
                        val r = (chain.proceed() as? Boolean) ?: false
                        if (!r) log(Log.INFO, TAG, "preview gate: iu.l1.b(xml)->false (msg has no live attach?)")
                        r
                    }
                    log(Log.INFO, TAG, "preview gate: iu.l1.b(xml) traced")
                }.onFailure { log(Log.WARN, TAG, "iu.l1 trace skipped", it) }
                // q1.B 静态总开关：画廊构造时 B = gate.a() 赋值一次；若构造时序早于 hook 就恒 false。
                // 直接置 true，不等构造赋值（ponytail：字段名 B 单字母，混淆后稳定因为是 q1 内唯一 static boolean？否——按类型+static 找，找不到就跳过）。
                runCatching {
                    val q1 = Class.forName("com.tencent.mm.ui.chatting.gallery.q1", false, loader)
                    val f = q1.declaredFields.firstOrNull {
                        java.lang.reflect.Modifier.isStatic(it.modifiers) && it.type == Boolean::class.javaPrimitiveType
                    } ?: error("q1 static boolean not found")
                    f.isAccessible = true
                    f.setBoolean(null, true)
                    log(Log.INFO, TAG, "preview gate: q1.${f.name}=true (static B)")
                }.onFailure { log(Log.WARN, TAG, "q1.B force skipped", it) }
            } else {
                for (gateName in arrayOf("nm5.f", "mq5.f", "lo5.f")) {
                    runCatching {
                        val g = Class.forName(gateName, false, loader)
                        hook(g.getDeclaredMethod("a")).setPriority(PRIORITY_HIGHEST).intercept { _ -> true }
                        log(Log.INFO, TAG, "preview gate: $gateName.a() -> true")
                    }
                }
            }
        } catch (t: Throwable) {
            log(Log.WARN, TAG, "preview gate hook failed", t)
        }

        // ----- 3180 共享设备断言（根因：mq5/bk4/jw3/og3 等 4+ 处由直读 wp.b.e 改为 ss/v.c()，hook 一处全通；旧版无此方法则跳过） -----
        runCatching {
            val v = Class.forName("ss.v", false, loader)
            val c = v.getDeclaredMethod("c")
            val rt = c.returnType
            if (rt == Boolean::class.javaPrimitiveType || rt == java.lang.Boolean::class.java) {
                hook(c).setPriority(PRIORITY_HIGHEST).intercept { _ -> true }
                log(Log.INFO, TAG, "os-support gate: ss.v.c() -> true")
            } else {
                log(Log.WARN, TAG, "os-support gate: ss.v.c() returns ${rt.name}, skip force (avoid ClassCastException)")
            }
        }.onFailure { log(Log.WARN, TAG, "ss.v.c hook skipped (pre-3180?)", it) }

        // ----- 设备 HEVC 硬件编码能力放行（让 Pixel 走硬件编码器，不卡软编） -----
        try {
            val checkerCls = Class.forName("px3.n", false, loader)
            for (m in checkerCls.methods) {
                if (m.name == "c" && m.parameterTypes.size == 1 && m.returnType == Boolean::class.javaPrimitiveType) {
                    hook(m)
                        .setPriority(PRIORITY_HIGHEST)
                        .intercept { _ -> true }
                    break
                }
            }
        } catch (_: Throwable) {}

        // ----- 直通 Remux 转码：跳过软/硬编直接复制目标文件（解决聊天与朋友圈转码卡死/降级/发表失败） -----
        // 结构探测：同类含「三 String 挂起」+「RecordConfigProvider 挂起」= remux worker（三版验证）
        try {
            val probed = DexProbe.findRemux(appApkPath())
            val remuxCls = probed?.let { p ->
                runCatching { Class.forName(p.worker, false, loader) }.getOrNull().also {
                    if (it != null) log(Log.INFO, TAG, "dex-probe remux: ${p.worker}.${p.chat}/${p.sns} -> ${p.result}")
                }
            } ?: throw ClassNotFoundException("no remux class (dex-probe failed)")
            for (m in remuxCls.methods) {
                // 1. 聊天 C2C 实况转码直通（签名特征：3+ 参且前 3 参均为 String；src,dst,thumb）
                if (m.name == probed?.chat || (probed == null && m.parameterTypes.size >= 4 &&
                            m.parameterTypes[0] == String::class.java && m.parameterTypes[1] == String::class.java &&
                            m.parameterTypes[2] == String::class.java && m.name.length <= 2)) {
                    hook(m)
                        .setPriority(PRIORITY_HIGHEST)
                        .intercept { chain ->
                            val args = chain.getArgs()
                            val srcPath = args[0] as? String ?: ""
                            val dstPath = args[1] as? String ?: ""
                            val thumbPath = args.getOrNull(2) as? String ?: ""
                            log(Log.INFO, TAG, "chat remux bypass: src=$srcPath dst=$dstPath thumb=$thumbPath")
                            var copyOk = false
                            if (srcPath.isNotEmpty() && dstPath.isNotEmpty()) {
                                try {
                                    val src = File(srcPath)
                                    val dst = File(dstPath)
                                    dst.parentFile?.mkdirs()
                                    if (src.isFile && src.length() > 0L) {
                                        src.copyTo(dst, overwrite = true)
                                        copyOk = true
                                        log(Log.INFO, TAG, "chat remux copy ok: ${src.length()}B -> $dstPath")
                                    }
                                } catch (t: Throwable) {
                                    log(Log.ERROR, TAG, "chat remux copy failed", t)
                                }
                            }
                            // 复制失败必须回退原生 remux：返回一个 ok=false 的结果对象等于把发送判死，
                            // 原生路径连跑的机会都没有
                            if (!copyOk) {
                                log(Log.WARN, TAG, "chat remux copy not ok, fallback to original remux")
                                return@intercept chain.proceed()
                            }
                            ensureThumbFile(srcPath, thumbPath)
                            newRemuxResult(loader, true) ?: chain.proceed()
                        }
                    log(Log.INFO, TAG, "${remuxCls.name}.${m.name} (chat remux) bypass hooked")
                }

                // 2. 朋友圈 SNS 实况转码直通（签名特征：2 参 RecordConfigProvider + Continuation）
                if (m.parameterTypes.size == 2 && m.parameterTypes[0].name == "com.tencent.mm.plugin.recordvideo.jumper.RecordConfigProvider") {
                    hook(m)
                        .setPriority(PRIORITY_HIGHEST)
                        .intercept { chain ->
                            val provider = chain.getArgs()[0]
                            var srcPath = ""
                            var dstPath = ""
                            var thumbPath = ""
                            if (provider != null) {
                                val p = readProviderPaths(provider)
                                srcPath = p.src
                                dstPath = p.dst
                                thumbPath = p.thumb
                                if (srcPath.isNotEmpty() || dstPath.isNotEmpty()) {
                                    log(Log.INFO, TAG, "sns remux bypass: src=$srcPath dst=$dstPath thumb=$thumbPath (fields=${p.fieldNames})")
                                }
                            }
                            // 字段读不到就回退原生 remux，绝不硬返回失败结果
                            if (srcPath.isEmpty() || dstPath.isEmpty()) {
                                log(Log.WARN, TAG, "sns remux provider paths unreadable, fallback to original remux")
                                return@intercept chain.proceed()
                            }
                            var copyOk = false
                            try {
                                val src = File(srcPath)
                                val dst = File(dstPath)
                                dst.parentFile?.mkdirs()
                                if (src.isFile && src.length() > 0L) {
                                    src.copyTo(dst, overwrite = true)
                                    copyOk = true
                                    log(Log.INFO, TAG, "sns remux copy ok: ${src.length()}B -> $dstPath")
                                }
                            } catch (t: Throwable) {
                                log(Log.ERROR, TAG, "sns remux copy failed", t)
                            }
                            if (!copyOk) {
                                log(Log.WARN, TAG, "sns remux copy not ok, fallback to original remux")
                                return@intercept chain.proceed()
                            }
                            ensureThumbFile(srcPath, thumbPath)
                            newRemuxResult(loader, true) ?: chain.proceed()
                        }
                    log(Log.INFO, TAG, "${remuxCls.name}.${m.name} (sns remux) bypass hooked")
                }
            }
        } catch (t: Throwable) {
            log(Log.WARN, TAG, "remux bypass hook setup failed (non-fatal)", t)
        }

        // ----- Android 17 跨进程 Parcelable 脱敏传递（解决 system_server 反序列化 BadParcelableException） -----
        // 只对朋友圈/实况相关的 Parcelable（按 key 或类名判断，如 sns_cmd_list、SnsPublishLivePhotoItem）序列化为 byte[]，
        // 躲过 system_server 校验后在接收端用微信 classloader 还原。微信内部热路径的 preloadProfiler/data 等一律不碰。
        try {
            val intentCls = android.content.Intent::class.java

            // 1a. putParcelableArrayListExtra(String, ArrayList) —— 列表形态
            val putParcList = intentCls.getMethod("putParcelableArrayListExtra", String::class.java, java.util.ArrayList::class.java)
            hook(putParcList)
                .setPriority(PRIORITY_HIGHEST)
                .intercept { chain ->
                    val key = chain.getArgs()[0] as? String ?: ""
                    val list = chain.getArgs()[1] as? java.util.ArrayList<*>
                    val intent = chain.getThisObject() as? android.content.Intent
                    if (intent != null && list != null && list.isNotEmpty() && isLivePhotoExtra(key, list.firstOrNull()?.javaClass)) {
                        try {
                            val parcel = android.os.Parcel.obtain()
                            parcel.writeList(list)
                            val bytes = parcel.marshall()
                            parcel.recycle()
                            intent.putExtra(PARCEL_BLOB_PREFIX + key, bytes)
                            log(Log.INFO, TAG, "parcelable list sanitized for intent: key=$key count=${list.size} bytes=${bytes.size}")
                            return@intercept intent
                        } catch (t: Throwable) {
                            log(Log.WARN, TAG, "parcelable list sanitization failed, fallback normal", t)
                        }
                    }
                    chain.proceed()
                }

            // 1b. putExtra(String, Parcelable) —— 单对象形态（sns_cmd_list 等朋友圈发表走这里）
            val putParc = intentCls.getMethod("putExtra", String::class.java, android.os.Parcelable::class.java)
            hook(putParc)
                .setPriority(PRIORITY_HIGHEST)
                .intercept { chain ->
                    val key = chain.getArgs()[0] as? String ?: ""
                    val value = chain.getArgs()[1]
                    val intent = chain.getThisObject() as? android.content.Intent
                    if (intent != null && value != null && isLivePhotoExtra(key, value.javaClass)) {
                        try {
                            val parcel = android.os.Parcel.obtain()
                            parcel.writeParcelable(value as android.os.Parcelable, 0)
                            val bytes = parcel.marshall()
                            parcel.recycle()
                            intent.putExtra(PARCEL_BLOB1_PREFIX + key, bytes)
                            log(Log.INFO, TAG, "parcelable sanitized for intent: key=$key bytes=${bytes.size}")
                            return@intercept intent
                        } catch (t: Throwable) {
                            log(Log.WARN, TAG, "parcelable sanitization failed, fallback normal", t)
                        }
                    }
                    chain.proceed()
                }

            // 2a. getParcelableArrayListExtra —— 列表还原
            val getParcList = intentCls.getMethod("getParcelableArrayListExtra", String::class.java)
            hook(getParcList)
                .setPriority(PRIORITY_HIGHEST)
                .intercept { chain ->
                    val key = chain.getArgs()[0] as? String ?: ""
                    val intent = chain.getThisObject() as? android.content.Intent
                    val blobKey = PARCEL_BLOB_PREFIX + key
                    if (intent != null && intent.hasExtra(blobKey)) {
                        val bytes = intent.getByteArrayExtra(blobKey)
                        if (bytes != null && bytes.isNotEmpty()) {
                            try {
                                val parcel = android.os.Parcel.obtain()
                                parcel.unmarshall(bytes, 0, bytes.size)
                                parcel.setDataPosition(0)
                                val list = java.util.ArrayList<Any?>()
                                parcel.readList(list, loader)
                                parcel.recycle()
                                log(Log.INFO, TAG, "parcelable list restored from blob: key=$key count=${list.size}")
                                return@intercept list
                            } catch (t: Throwable) {
                                log(Log.WARN, TAG, "parcelable restore failed from blob", t)
                            }
                        }
                    }
                    chain.proceed()
                }

            // 2b. getParcelableExtra —— 单对象还原
            val getParc = intentCls.getMethod("getParcelableExtra", String::class.java)
            hook(getParc)
                .setPriority(PRIORITY_HIGHEST)
                .intercept { chain ->
                    val key = chain.getArgs()[0] as? String ?: ""
                    val intent = chain.getThisObject() as? android.content.Intent
                    val blobKey = PARCEL_BLOB1_PREFIX + key
                    if (intent != null && intent.hasExtra(blobKey)) {
                        val bytes = intent.getByteArrayExtra(blobKey)
                        if (bytes != null && bytes.isNotEmpty()) {
                            try {
                                val parcel = android.os.Parcel.obtain()
                                parcel.unmarshall(bytes, 0, bytes.size)
                                parcel.setDataPosition(0)
                                @Suppress("DEPRECATION")
                                val v: android.os.Parcelable? = parcel.readParcelable(loader)
                                parcel.recycle()
                                log(Log.INFO, TAG, "parcelable restored from blob: key=$key")
                                return@intercept v
                            } catch (t: Throwable) {
                                log(Log.WARN, TAG, "parcelable restore failed from blob", t)
                            }
                        }
                    }
                    chain.proceed()
                }
            log(Log.INFO, TAG, "Android 17 Intent parcelable sanitizer hooked")
        } catch (t: Throwable) {
            log(Log.WARN, TAG, "parcelable sanitizer hook setup failed", t)
        }

        // ----- MMKV.initialize / mmkvWithID 钩子（补丁版 MMKV） -----
        try {
            val mmkvCls = Class.forName(MMKV_CLASS, false, loader)
            for (m in mmkvCls.methods) {
                if (m.name == "initialize" && java.lang.reflect.Modifier.isStatic(m.modifiers)) {
                    hook(m).setPriority(PRIORITY_HIGHEST).intercept { chain ->
                        val r = chain.proceed()
                        // 我们自己 mmkv() 里的 initialize 调用不触发写入（防递归）
                        if (!sInMmkvInit && !allWritesDone()) {
                            try { attemptConfigWrites() } catch (_: Throwable) {}
                        }
                        r
                    }
                }
            }
            for (m in mmkvCls.methods) {
                if (m.name == "mmkvWithID" && java.lang.reflect.Modifier.isStatic(m.modifiers)) {
                    hook(m).setPriority(PRIORITY_HIGHEST).intercept { chain ->
                        val r = chain.proceed()
                        if (r != null) {
                            val id = chain.getArgs().firstOrNull() as? String
                            if (id != null) boundedPut(sCachedMmkv, MAX_MMKV_CACHE, id, r)
                        }
                        r
                    }
                }
            }
            log(Log.INFO, TAG, "MMKV initialize/mmkvWithID hooks registered")
        } catch (t: Throwable) {
            log(Log.WARN, TAG, "MMKV hook setup failed (non-fatal)", t)
        }
    }

    // ==================== 核心实例注入 ====================

    /** 反射创建 LivePhotoCore 并写入 wp.b.b（消除 null 短路） */
    private fun installCoreInstance(wpb: Class<*>, loader: ClassLoader): Boolean {
        return try {
            val core = Class.forName(CLS_CORE, false, loader)
                .getDeclaredConstructor().newInstance()
            val f = findCoreField(wpb) ?: return false
            f.isAccessible = true
            f.set(null, core)
            true
        } catch (t: Throwable) {
            log(Log.ERROR, TAG, "installCoreInstance failed", t)
            false
        }
    }

    /** 静态布尔字段按类型找（wrapper 的「是否支持」开关），不依赖字段名 */
    private fun setStaticBool(wpb: Class<*>, @Suppress("UNUSED_PARAMETER") name: String, value: Boolean): Boolean {
        return try {
            val f = wpb.declaredFields.firstOrNull {
                java.lang.reflect.Modifier.isStatic(it.modifiers) && it.type == Boolean::class.javaPrimitiveType
            } ?: return false
            f.isAccessible = true
            f.setBoolean(null, value)
            true
        } catch (t: Throwable) {
            log(Log.ERROR, TAG, "setStaticBool failed", t)
            false
        }
    }

    // ==================== 实况识别与视频提取 ====================

    /** 批量解析 MediaStore 图片路径并做运动照片检测（路径映射带 TTL，运动检测结果按 path@size 缓存） */
    private fun detectLivePhotos(ids: List<Long>): HashMap<Long, Boolean> {
        val out = HashMap<Long, Boolean>()
        val app = hostApp() ?: return out
        val idToPath = resolveImagePaths(app, ids)
        for ((id, path) in idToPath) {
            val len = runCatching { File(path).length() }.getOrDefault(-1L)
            val key = "$path@$len"
            val cached = synchronized(sLiveCache) { sLiveCache[key] }
            out[id] = cached ?: isMotionPhotoFile(path).also { putMotion(key, it) }
        }
        return out
    }

    /** 运动照片检测结果缓存（key = path@size，访问序 LRU；相册反复回调 isLivePhoto 时不再重扫磁盘） */
    private val sLiveCache = LinkedHashMap<String, Boolean>(128, 0.75f, true)

    private fun putMotion(key: String, value: Boolean) {
        synchronized(sLiveCache) {
            while (sLiveCache.size >= LIVE_CACHE_MAX) {
                val it = sLiveCache.entries.iterator()
                if (!it.hasNext()) break
                it.next()
                it.remove()
            }
            sLiveCache[key] = value
        }
    }

    /** MediaStore _id -> (path, 查询时间) 缓存，避免相册每次回调都全量查库 */
    private val sPathCache = HashMap<Long, Pair<String, Long>>()

    /** MediaStore 分块查询 _id -> _data（带 TTL 缓存，命中的 id 不再查库） */
    private fun resolveImagePaths(app: Application, ids: List<Long>): Map<Long, String> {
        val result = HashMap<Long, String>()
        if (ids.isEmpty()) return result
        val missing = ArrayList<Long>()
        val now = System.currentTimeMillis()
        synchronized(sPathCache) {
            for (id in ids) {
                val e = sPathCache[id]
                if (e != null && now - e.second < PATH_CACHE_TTL_MS) result[id] = e.first else missing.add(id)
            }
        }
        if (missing.isEmpty()) return result
        val uri: Uri = MediaStore.Images.Media.EXTERNAL_CONTENT_URI
        val chunk = 300
        var i = 0
        while (i < missing.size) {
            val part = missing.subList(i, minOf(i + chunk, missing.size))
            i += chunk
            val sel = StringBuilder("_id IN (")
            val args = arrayOfNulls<String>(part.size)
            part.forEachIndexed { idx, id ->
                if (idx > 0) sel.append(',')
                sel.append('?')
                args[idx] = id.toString()
            }
            sel.append(')')
            var c: Cursor? = null
            try {
                c = app.contentResolver.query(uri, PROJECTION, sel.toString(), args, null)
                while (c != null && c.moveToNext()) {
                    val id = c.getLong(0)
                    val path = c.getString(1)
                    if (!path.isNullOrEmpty()) {
                        result[id] = path
                        synchronized(sPathCache) {
                            if (sPathCache.size >= PATH_CACHE_MAX) sPathCache.clear()
                            sPathCache[id] = path to now
                        }
                    }
                }
            } catch (t: Throwable) {
                log(Log.ERROR, TAG, "resolveImagePaths query failed", t)
            } finally {
                try { c?.close() } catch (_: Throwable) {}
            }
        }
        return result
    }

    /** 运动照片检测：从文件尾部向前分块找 MP4 ftyp box，找到即停；最多回扫 TAIL_WINDOW */
    private fun isMotionPhotoFile(path: String): Boolean {
        return try {
            val f = File(path)
            if (!f.isFile || f.length() < 64L) return false
            val len = f.length()
            val scanFloor = maxOf(0L, len - TAIL_WINDOW)
            RandomAccessFile(f, "r").use { raf ->
                var end = len
                while (end > scanFloor) {
                    val size = minOf(SCAN_CHUNK.toLong(), end - scanFloor).toInt()
                    // 多读 8 字节做跨块重叠，防止 ftyp box 恰好骑在分块边界上漏检
                    val buf = ByteArray(size + 8)
                    raf.seek(end - size)
                    var got = 0
                    while (got < buf.size) {
                        val n = raf.read(buf, got, buf.size - got)
                        if (n < 0) break
                        got += n
                    }
                    if (findFtyp(buf) >= 0) return true
                    end -= size
                }
                false
            }
        } catch (t: Throwable) {
            log(Log.WARN, TAG, "isMotionPhotoFile($path) error", t)
            false
        }
    }

    /**
     * 从 mediaId 对应的图片中提取内嵌 MP4 写到 savePath，
     * 返回微信期望的 JSON；无法完成返回 null。
     */
    private fun tryExtractVideo(mediaId: Long, savePath: String): String? {
        if (savePath.isEmpty()) return null
        val app = hostApp() ?: return null
        val srcPath = resolveImagePaths(app, listOf(mediaId))[mediaId] ?: return null
        return try {
            val src = File(srcPath)
            val data = src.readBytes()
            val off = findFtyp(data)
            if (off < 0) return null
            val dst = File(savePath)
            dst.parentFile?.mkdirs()
            java.io.FileOutputStream(dst).use { fos ->
                fos.write(data, off, data.size - off)
            }
            boundedPut(sVideoSource, MAX_VIDEO_SOURCE, dst.absolutePath, srcPath)
            val durationMs = parseMvhdDurationMs(data, off)
            val (w, h) = parseTkhdSize(data, off)
            val durField = if (durationMs > 0L) ",\"videoDuration\":$durationMs" else ""
            val sizeField = if (w > 0 && h > 0) ",\"videoWidth\":$w,\"videoHeight\":$h" else ""
            val json =
                "{\"errorCode\":0,\"videoPath\":\"${dst.absolutePath.replace("\\", "\\\\")}\"," +
                    "\"videoSize\":${data.size - off}$durField$sizeField,\"coverTimeStampMs\":0}"
            json
        } catch (t: Throwable) {
            log(Log.ERROR, TAG, "tryExtractVideo($srcPath) failed", t)
            null
        }
    }

    // ==================== 导出：合成动态 JPEG ====================

    /** videoFilePath -> 源图片路径（提取时记录，供导出与转码阶段回查） */
    private val sVideoSource = LinkedHashMap<String, String>()

    /** RecordConfigProvider 上读出的三条路径（src/dst/thumb）与命中的字段名（用于日志） */
    private data class ProviderPaths(val src: String, val dst: String, val thumb: String, val fieldNames: String)

    /** 从 RecordConfigProvider 读 (src, dst, thumb)：先按 A/B/C 名单快路径，再退化到「声明的前三个 String 字段」 */
    private fun readProviderPaths(provider: Any): ProviderPaths {
        val pCls = provider.javaClass
        // 快路径：A/B/C 字段名（已验证版本）
        val named = arrayOf("A", "B", "C").map { name ->
            runCatching {
                val f = runCatching { pCls.getField(name) }.getOrElse { pCls.getDeclaredField(name) }
                f.isAccessible = true
                f.get(provider) as? String ?: ""
            }.getOrDefault("")
        }
        if (named.all { it.isNotEmpty() }) {
            return ProviderPaths(named[0], named[1], named[2], "A/B/C")
        }
        // 结构退化：本类 + 父类声明顺序的前三个 String 字段（字段名漂移也能读）
        val fields = (pCls.declaredFields.toList() + (pCls.superclass?.declaredFields?.toList() ?: emptyList()))
            .filter { it.type == String::class.java }
        if (fields.size >= 3) {
            fields.forEach { it.isAccessible = true }
            val vals = fields.take(3).map { runCatching { it.get(provider) as? String ?: "" }.getOrDefault("") }
            return ProviderPaths(vals[0], vals[1], vals[2], fields.take(3).joinToString("/") { f -> f.name })
        }
        return ProviderPaths("", "", "", "")
    }

    /** 构造 remux 结果对象（(ZI) 构造器）：优先用 dex 探测到的结果类，回退已知名单 */
    private fun newRemuxResult(loader: ClassLoader, ok: Boolean): Any? {
        val names = arrayOfNulls<String>(3).also {
            it[0] = runCatching { DexProbe.findRemux(appApkPath())?.result }.getOrNull()
            it[1] = "re0.e"; it[2] = "ad0.e"
        }
        for (n in names) {
            if (n.isNullOrEmpty()) continue
            try {
                val ctor = Class.forName(n, false, loader).getDeclaredConstructor(
                    Boolean::class.javaPrimitiveType,
                    Int::class.javaPrimitiveType
                )
                ctor.isAccessible = true
                return ctor.newInstance(ok, 0)
            } catch (_: Throwable) {}
        }
        return null
    }

    /** 微信 APK 路径（供 DexProbe 扫描；探测失败不影响主流程） */
    private fun appApkPath(): String = sAppContext?.applicationInfo?.sourceDir ?: ""

    /** 确保转码产物的封面缩略图存在（若不存在则从源图生成/复制，满足微信 UploadManager 的存在性校验） */
    private fun ensureThumbFile(srcVideoPath: String, thumbPath: String) {
        if (thumbPath.isEmpty()) return
        val dst = File(thumbPath)
        if (dst.isFile && dst.length() > 0L) return
        dst.parentFile?.mkdirs()
        // 1. 从 sVideoSource 反查原始图片提取首部纯 JPEG
        val srcImg = synchronized(sVideoSource) { sVideoSource[srcVideoPath] }
        if (!srcImg.isNullOrEmpty()) {
            val f = File(srcImg)
            if (f.isFile && f.length() > 0L) {
                try {
                    val data = f.readBytes()
                    val ftypOff = findFtyp(data)
                    val jpegLen = if (ftypOff > 0) ftypOff else data.size
                    java.io.FileOutputStream(dst).use { it.write(data, 0, jpegLen) }
                    log(Log.INFO, TAG, "thumb generated from srcImg: ${jpegLen}B -> $thumbPath")
                    return
                } catch (t: Throwable) {
                    log(Log.WARN, TAG, "ensureThumbFile failed from $srcImg", t)
                }
            }
        }
        // 2. 兜底：在源视频同目录下找任意 jpg 作为封面
        val dir = File(srcVideoPath).parentFile
        if (dir != null && dir.isDirectory) {
            val jpg = dir.listFiles { _, name -> name.endsWith(".jpg", true) || name.endsWith(".jpeg", true) }
                ?.sortedByDescending { it.lastModified() }?.firstOrNull()
            if (jpg != null && jpg.isFile && jpg.length() > 0L) {
                try {
                    jpg.copyTo(dst, overwrite = true)
                    log(Log.INFO, TAG, "thumb copied from sibling: ${jpg.length()}B -> $thumbPath")
                    return
                } catch (_: Throwable) {}
            }
        }
    }

    private fun readJpegFile(f: File): ByteArray? {
        return try {
            if (!f.isFile || f.length() < 4L) return null
            val b = f.readBytes()
            if (b[0] == 0xFF.toByte() && b[1] == 0xD8.toByte()) b else null
        } catch (_: Throwable) {
            null
        }
    }

    private fun findEmbeddedVideoIn(b: ByteArray): ByteArray? {
        val off = findFtyp(b)
        return if (off >= 0) b.copyOfRange(off, b.size) else null
    }

    /**
     * exportLivePhoto(json) 真实实现。
     * json 字段：{videoPath: 独立视频路径, coverPath: 封面输出, exportPath: 合成动态JPEG输出,
     *            coverTimeStampMs}
     * 行为：image(JPEG) + video(MP4) 直接拼接成动态照片格式写入 exportPath；
     *      封面写 coverPath；确保 videoPath 存在。成功返回 true。
     */
    private fun tryExportLivePhoto(json: String): Boolean {
        if (json.isBlank()) return false
        return try {
            val obj = org.json.JSONObject(json)
            val videoPath = obj.optString("videoPath")
            val coverPath = obj.optString("coverPath")
            val exportPath = obj.optString("exportPath")
            if (exportPath.isEmpty()) {
                log(Log.WARN, TAG, "export: no exportPath in json")
                return false
            }

            // ---- 收集视频字节 ----
            var videoBytes: ByteArray? = null
            if (videoPath.isNotEmpty()) {
                val vf = File(videoPath)
                if (vf.isFile && vf.length() > 64L) videoBytes = vf.readBytes()
            }

            // ---- 收集图像字节 ----
            var imageBytes: ByteArray? = null
            imageBytes = readJpegFile(File(coverPath))
            if (imageBytes == null && videoPath.isNotEmpty()) {
                synchronized(sVideoSource) { imageBytes = readJpegFile(File(sVideoSource[videoPath])) }
            }
            if (imageBytes == null && !coverPath.isNullOrEmpty()) {
                // 封面路径同目录找同名/任意 jpg 兜底
                val dir = File(coverPath).parentFile
                if (dir != null && dir.isDirectory) {
                    val cand = dir.listFiles { _, name -> name.endsWith(".jpg", true) || name.endsWith(".jpeg", true) }
                        ?.sortedByDescending { it.lastModified() }?.firstOrNull()
                    if (cand != null) imageBytes = readJpegFile(cand)
                }
            }

            // ---- 图像里若已内嵌视频而视频缺失，可反向提取 ----
            if (videoBytes == null && imageBytes != null) {
                videoBytes = findEmbeddedVideoIn(imageBytes)
            }
            val vb = videoBytes
            val ib = imageBytes
            if (vb == null || ib == null) {
                log(Log.WARN, TAG, "export: missing pieces (img=${ib?.size}, video=${vb?.size})")
                return false
            }

            // ---- 输出 ----
            File(exportPath).parentFile?.mkdirs()
            java.io.FileOutputStream(File(exportPath)).use { it.write(ib + vb) }
            if (coverPath.isNotEmpty()) {
                val cf = File(coverPath)
                cf.parentFile?.mkdirs()
                if (!cf.isFile) java.io.FileOutputStream(cf).use { it.write(ib) }
            }
            if (videoPath.isNotEmpty() && !File(videoPath).isFile) {
                java.io.FileOutputStream(File(videoPath)).use { it.write(vb) }
            }
            log(
                Log.INFO, TAG,
                "export ok: img=${ib.size}B video=${vb.size}B -> $exportPath"
            )
            true
        } catch (t: Throwable) {
            log(Log.ERROR, TAG, "tryExportLivePhoto failed", t)
            false
        }
    }

    /** 在视频数据里找 mvhd 解析时长毫秒（全范围扫描 + box 大小合法性校验）；失败返回 0 */
    private fun parseMvhdDurationMs(data: ByteArray, from: Int): Long {
        return try {
            var i = from
            val end = data.size - 4
            while (i < end) {
                if (data[i] == 'm'.code.toByte() && data[i + 1] == 'v'.code.toByte() &&
                    data[i + 2] == 'h'.code.toByte() && data[i + 3] == 'd'.code.toByte()
                ) {
                    // mvhd 前面 4 字节是自身 box size（典型 100~152）
                    val boxSize = readI32(data, i - 4)
                    if (boxSize in 80..4096) {
                        val p = i + 4 // version byte
                        val dur = if (data[p].toInt() == 1) {
                            // v1: creation(8) modification(8) timescale(4)@p+20 duration(8)@p+24
                            val ts = readI32(data, p + 20)
                            val du = readI64(data, p + 24)
                            if (ts > 0) du * 1000 / ts else 0L
                        } else {
                            // v0: creation(4) modification(4) timescale(4)@p+12 duration(4)@p+16
                            val ts = readI32(data, p + 12)
                            val du = readI32(data, p + 16).toLong() and 0xFFFFFFFFL
                            if (ts > 0) du * 1000 / ts else 0L
                        }
                        if (dur > 0) return dur
                    }
                }
                i++
            }
            0L
        } catch (_: Throwable) {
            0L
        }
    }

    private fun readI32(b: ByteArray, o: Int): Int =
        ((b[o].toInt() and 0xFF) shl 24) or ((b[o + 1].toInt() and 0xFF) shl 16) or
            ((b[o + 2].toInt() and 0xFF) shl 8) or (b[o + 3].toInt() and 0xFF)

    private fun readI64(b: ByteArray, o: Int): Long {
        var v = 0L
        for (k in 0 until 8) v = (v shl 8) or (b[o + k].toLong() and 0xFF)
        return v
    }

    /** 反向扫描 ftyp box 头（[size:4]['f','t','y','p']），返回起始偏移或 -1 */
    private fun findFtyp(buf: ByteArray): Int {
        var i = buf.size - 8
        while (i >= 0) {
            if (buf[i + 4] == 'f'.code.toByte() && buf[i + 5] == 't'.code.toByte() &&
                buf[i + 6] == 'y'.code.toByte() && buf[i + 7] == 'p'.code.toByte()
            ) {
                val sz = readI32(buf, i)
                if (sz >= 8 && sz < 200_000_000) return i
            }
            i--
        }
        return -1
    }

    /** 在视频数据里找 tkhd box 解析宽高（16.16 定点数→整数）；失败返回 (0,0) */
    private fun parseTkhdSize(data: ByteArray, from: Int): Pair<Int, Int> {
        return try {
            var i = from
            val end = data.size - 4
            while (i < end) {
                if (data[i] == 't'.code.toByte() && data[i + 1] == 'k'.code.toByte() &&
                    data[i + 2] == 'h'.code.toByte() && data[i + 3] == 'd'.code.toByte()
                ) {
                    val boxSize = readI32(data, i - 4)
                    if (boxSize in 80..4096) {
                        val p = i + 4 // version 字节
                        val off = if (data[p].toInt() == 1) 88 else 76
                        val w = ((readI32(data, p + off).toLong() and 0xFFFFFFFFL) ushr 16).toInt()
                        val h = ((readI32(data, p + off + 4).toLong() and 0xFFFFFFFFL) ushr 16).toInt()
                        if (w in 2..19200 && h in 2..19200) return Pair(w, h)
                    }
                }
                i++
            }
            0 to 0
        } catch (_: Throwable) {
            0 to 0
        }
    }

    // ==================== 配置写入（持久收敛：读回校验 + 多触发点） ====================

    private val sWriteLock = Any()
    /** 微信已打开的 MMKV 实例缓存（hook mmkvWithID 截获，避免补丁下直接调失败）；设上限防长期运行无限增长 */
    private val sCachedMmkv = LinkedHashMap<String, Any>()

    /** 有界写入：超限时淘汰最老一条（插入序 LinkedHashMap），防止长期运行内存膨胀 */
    private fun <K, V> boundedPut(map: LinkedHashMap<K, V>, max: Int, key: K, value: V) {
        synchronized(map) {
            while (map.size >= max) {
                val it = map.entries.iterator()
                if (!it.hasNext()) break
                it.next()
                it.remove()
            }
            map[key] = value
        }
    }
    private var sAppContext: android.content.Context? = null
    private var sPreviewDone = false
    private var sSendDone = false
    private var sExptDone = false
    private var sStage2Done = false
    private var sAttemptCount = 0
    private var sLastAttemptMs = 0L

    private fun allWritesDone(): Boolean =
        sPreviewDone && sSendDone && sExptDone && sStage2Done

    /** 延迟重试（0/8s/20s），每次间隔至少 5s（防 onResume 触发刷爆） */
    private fun scheduleConfigWrites() {
        val handler = android.os.Handler(android.os.Looper.getMainLooper())
        val delays = longArrayOf(0L, 8_000L, 20_000L)
        for (d in delays) {
            handler.postDelayed({ runAttempt() }, d)
        }
    }

    private fun runAttempt() {
        val now = System.currentTimeMillis()
        synchronized(sWriteLock) {
            if (now - sLastAttemptMs < 5_000L) return // 防重入
            sLastAttemptMs = now
            sAttemptCount++
        }
        try {
            attemptConfigWrites()
        } catch (t: Throwable) {
            log(Log.WARN, TAG, "config write attempt #$sAttemptCount failed", t)
        }
    }

    private fun attemptConfigWrites() {
        // fork 副本里 MMKV 状态是被继承的半成品，写 MMKV 会 futex 死锁；只在原主进程里写
        if (!isMainPid()) return
        val ctx = sAppContext ?: return
        synchronized(sWriteLock) {
            var dirty = false
            val mkv = if (!sPreviewDone || !sSendDone) mmkv(MMKV_REPAIRER) else null

            // ---- 批量写入所有实况相关 Repairer 配置 ----
            for (key in ALL_REPAIRER_KEYS) {
                // Hevc_Soft_Encode 置 0（禁用软编，走硬件硬编通道）
                val targetVal = if (key == "RepairerConfig_Chatting_C2C_Live_Hevc_Soft_Encode") 0 else 1
                if (mkv != null && mmkvGetInt(mkv, key, -1) != targetVal) {
                    mmkvPutInt(mkv, key, targetVal); mmkvSync(mkv)
                    dirty = true
                    log(Log.INFO, TAG, "Repairer written: $key=$targetVal")
                }
            }
            sPreviewDone = true
            sSendDone = true
            // ---- 云控 expt 发送开关 ----
            if (!sExptDone) {
                val uin = ctx.getSharedPreferences(SP_SYSTEM_CONFIG, Application.MODE_PRIVATE)
                    .getInt(KEY_UIN, 0)
                if (uin != 0) {
                    val keyMkv = mmkv("${uin}_WxExptAppKeyMmkv")
                    val idMkv = mmkv("${uin}_WxExptAppIdMmkv")
                    if (keyMkv != null && idMkv != null) {
                        mmkvPutInt(keyMkv, KEY_EXPT_SEND, EXPT_ID_SEND)
                        mmkvPutString(idMkv, EXPT_ID_SEND.toString(), exptJson(EXPT_ID_SEND, KEY_EXPT_SEND))
                        mmkvSync(keyMkv); mmkvSync(idMkv)
                        if (mmkvGetInt(keyMkv, KEY_EXPT_SEND, 0) == EXPT_ID_SEND) {
                            sExptDone = true; dirty = true
                            log(Log.INFO, TAG, "expt written+verified: $KEY_EXPT_SEND")
                        }
                    }
                }
            }
            // ---- 阶段二检测（配置就绪后执行一次）----
            if (!sStage2Done && sPreviewDone && sExptDone) {
                sStage2Done = true
                handleStage2(ctx)
            }
            if (!allWritesDone()) {
                log(
                    Log.INFO, TAG,
                    "config pending: preview=$sPreviewDone send=$sSendDone expt=$sExptDone stage2=$sStage2Done"
                )
            } else if (dirty) {
                log(Log.INFO, TAG, "all config writes verified ✓")
            }
        }
    }

    private fun handleStage2(context: android.content.Context) {
        val sp = context.getSharedPreferences(SP_TINKER_SHARE, Application.MODE_PRIVATE)
        val installInfo = sp.getString(KEY_BOOTS_INSTALL, "")
        val hasPatch = !installInfo.isNullOrEmpty()
        nativePatchMode = hasPatch
        log(
            Log.INFO, TAG,
            "stage-2 check: tinker-boots-install-info=$installInfo, nativePatchMode=$hasPatch"
        )
        if (!hasPatch) return

        val uin = context.getSharedPreferences(SP_SYSTEM_CONFIG, Application.MODE_PRIVATE)
            .getInt(KEY_UIN, 0)
        if (uin == 0) return

        val keyMkv = mmkv("${uin}_WxExptAppKeyMmkv") ?: return
        val already = mmkvGetInt(keyMkv, KEY_WRITTEN_MARK, 0)
        if (already != 0) return
        mmkvPutInt(keyMkv, KEY_G6, EXPT_ID_G6)
        mmkvPutInt(keyMkv, KEY_WRITTEN_MARK, 1)
        val idMkv = mmkv("${uin}_WxExptAppIdMmkv") ?: return
        mmkvPutString(idMkv, EXPT_ID_G6.toString(), exptJson(EXPT_ID_G6, KEY_G6))
        mmkvSync(keyMkv)
        mmkvSync(idMkv)

        log(Log.INFO, TAG, "stage-2: G6 written (uin=$uin), applies on next WeChat restart")
        // 不再主动杀进程：杀主进程等于人为制造一次崩溃，会诱发微信反复自拉起、增加耗电；
        // G6 配置在下次自然重启微信时生效
    }

    // ==================== fork 副本回收（微信自 fork 同名子进程堆积 → 内存膨胀） ====================

    /** 启动 fork 副本回收器：跑在独立后台线程，主线程卡死（副本死锁的诱因）也不影响回收 */
    private fun scheduleForkReaper() {
        val t = Thread({
            try {
                Thread.sleep(60_000L)
                while (true) {
                    try {
                        reapForkChildren()
                    } catch (t: Throwable) {
                        log(Log.WARN, TAG, "fork reaper loop error", t)
                    }
                    Thread.sleep(FORK_REAPER_INTERVAL_MS)
                }
            } catch (t: Throwable) {
                log(Log.WARN, TAG, "fork reaper thread died", t)
            }
        }, "LPU-ForkReaper")
        t.isDaemon = true
        t.start()
    }

    /**
     * 回收微信自 fork 出来的同名副本。
     * 检测双路径：/proc/self/task 下的 children（内核直接记录本进程各线程 fork 的子进程，绕开 /proc 隐藏过滤）
     * + /proc 列表兜底。只杀超出 FORK_CHILD_MAX 的最老那批，刚 fork 的临时子进程不碰。
     */
    private fun reapForkChildren() {
        if (!isMainPid()) return
        val myPid = Process.myPid()

        // 路径 1：/proc/self/task/<tid>/children —— 内核记录的本进程 fork 子进程 pid
        val taskChildren = LinkedHashSet<Int>()
        try {
            val taskDir = File("/proc/self/task")
            for (t in taskDir.listFiles() ?: emptyArray()) {
                val txt = runCatching { t.resolve("children").readText().trim() }.getOrNull() ?: continue
                for (tok in txt.split(Regex("\\s+"))) {
                    val p = tok.toIntOrNull() ?: continue
                    if (p > 0 && p != myPid) taskChildren.add(p)
                }
            }
        } catch (t: Throwable) {
            log(Log.WARN, TAG, "fork reaper: task/children enumeration failed", t)
        }

        // 路径 2：/proc 列表兜底（旧逻辑，可能被安卓隐藏）
        val procChildren = HashSet<Int>()
        try {
            for (f in File("/proc").listFiles() ?: emptyArray()) {
                if (!f.isDirectory) continue
                val pid = f.name.toIntOrNull() ?: continue
                if (pid == myPid) continue
                val stat = runCatching { f.resolve("stat").readText() }.getOrNull() ?: continue
                val lp = stat.indexOf('(')
                val rp = stat.indexOf(')')
                if (lp < 0 || rp < 0) continue
                val comm = stat.substring(lp + 1, rp)
                val cmdline = runCatching { f.resolve("cmdline").readText() }.getOrElse { "" }
                if (comm != PKG_WECHAT && !cmdline.startsWith(PKG_WECHAT)) continue
                val rest = stat.substring(rp + 1).trim().split(Regex("\\s+"))
                if (rest.getOrNull(1)?.toIntOrNull() == myPid) procChildren.add(pid)
            }
        } catch (t: Throwable) {
            log(Log.WARN, TAG, "fork reaper: /proc scan failed", t)
        }

        val all = LinkedHashSet<Int>()
        all.addAll(taskChildren)
        all.addAll(procChildren)

        // 年龄尽力而为：读不到 /proc/<pid>/stat 就当成熟（仍可杀）
        val uptime = runCatching {
            File("/proc/uptime").readText().trim().split(Regex("\\s+"))[0].toDouble()
        }.getOrElse { -1.0 }
        val kids = ArrayList<Pair<Int, Double>>()
        for (pid in all) {
            val age = runCatching {
                val stat = File("/proc/$pid/stat").readText()
                val rest = stat.substring(stat.indexOf(')') + 1).trim().split(Regex("\\s+"))
                val st = rest.getOrNull(19)?.toLongOrNull() ?: -1L
                if (uptime > 0 && st > 0) uptime - st / 100.0 else -1.0
            }.getOrElse { -1.0 }
            kids.add(Pair(pid, age))
        }
        val mature = ArrayList<Pair<Int, Double>>()
        for ((pid, age) in kids) {
            if (age < 0 || age >= FORK_CHILD_MIN_AGE_SEC) mature.add(Pair(pid, age))
        }
        mature.sortWith(compareByDescending { it.second })
        var killed = 0
        for (i in FORK_CHILD_MAX until mature.size) {
            val (pid, age) = mature[i]
            try {
                Process.killProcess(pid)
                killed++
                log(Log.INFO, TAG, "fork reaper killed pid=$pid age=${age.toInt()}s")
            } catch (t: Throwable) {
                log(Log.WARN, TAG, "fork reaper kill failed pid=$pid", t)
            }
        }
        log(
            Log.INFO, TAG,
            "fork reaper: task-children=${taskChildren.size} proc=${procChildren.size} total=${all.size} mature=${mature.size} killed=$killed"
        )
    }

    // ==================== 反射 MMKV 工具 ====================

    /** 正在我们的 mmkv() 里调 initialize（防止 initialize hook 里的 attemptConfigWrites 递归） */
    @Volatile
    private var sInMmkvInit = false

    private fun mmkv(mmapId: String): Any? {
        // 优先用微信已打开的实例缓存（hook 截获）
        synchronized(sCachedMmkv) {
            sCachedMmkv[mmapId]?.let { return it }
        }
        // 缓存没有 → 用最终 classloader 解析，先 initialize（幂等）再 mmkvWithID
        val ctx = sAppContext ?: return null
        return try {
            val mmkvCls = Class.forName(MMKV_CLASS, false, ctx.classLoader)
            if (!sInMmkvInit) {
                sInMmkvInit = true
                try {
                    mmkvCls.getMethod("initialize", android.content.Context::class.java)
                        .invoke(null, ctx)
                } catch (ie: Throwable) {
                    log(Log.WARN, TAG, "MMKV.initialize failed: ${ie.cause ?: ie}")
                } finally {
                    sInMmkvInit = false
                }
            }
            mmkvCls.getMethod("mmkvWithID", String::class.java).invoke(null, mmapId)
        } catch (t: Throwable) {
            val cause = (t as? java.lang.reflect.InvocationTargetException)?.cause ?: t
            log(Log.ERROR, TAG, "mmkvWithID failed: $mmapId (${cause.javaClass.simpleName}: ${cause.message})")
            null
        }
    }

    private fun mmkvPutInt(mkv: Any, key: String, value: Int) {
        try {
            mkv.javaClass.getMethod("putInt", String::class.java, Int::class.javaPrimitiveType)
                .invoke(mkv, key, value)
        } catch (t: Throwable) {
            log(Log.ERROR, TAG, "mmkv putInt failed: $key", t)
        }
    }

    private fun mmkvPutString(mkv: Any, key: String, value: String) {
        try {
            mkv.javaClass.getMethod("putString", String::class.java, String::class.java)
                .invoke(mkv, key, value)
        } catch (t: Throwable) {
            log(Log.ERROR, TAG, "mmkv putString failed: $key", t)
        }
    }

    private fun mmkvGetInt(mkv: Any, key: String, def: Int): Int {
        return try {
            mkv.javaClass.getMethod("getInt", String::class.java, Int::class.javaPrimitiveType)
                .invoke(mkv, key, def) as? Int ?: def
        } catch (t: Throwable) {
            def
        }
    }

    private fun mmkvSync(mkv: Any) {
        try {
            mkv.javaClass.getMethod("sync").invoke(mkv)
        } catch (t: Throwable) {
            log(Log.ERROR, TAG, "mmkv sync failed", t)
        }
    }

    // ==================== 工具 ====================

    private fun hostApp(): Application? {
        return try {
            Class.forName("android.app.ActivityThread")
                .getMethod("currentApplication").invoke(null) as? Application
        } catch (t: Throwable) {
            null
        }
    }

    /** hook 参数安全转字符串 */
    private fun argsString(args: Any?): String = when (args) {
        is Array<*> -> args.joinToString(", ")
        is Collection<*> -> args.joinToString(", ")
        else -> args.toString()
    }

    /** 只对朋友圈/实况相关的 Parcelable 脱敏：按 key 或类名判断，避免误伤 preloadProfiler/data 等内部热路径 */
    private fun isLivePhotoExtra(key: String, clazz: Class<*>?): Boolean {
        // 钱包/支付相关一律不碰（曾致支付页崩溃，这是红线）
        if (key.contains("wallet", ignoreCase = true) || key.contains("pay", ignoreCase = true)) return false
        // 朋友圈发表链路里出现过的 key：sns_cmd_list / sns_temp_multi_pic_items / sns_gallery_thumb_location
        // / KMulti_Pic_Item_List / key_select_multi_pic_item —— 一个都不能漏，漏了发表就断
        if (key.contains("sns", ignoreCase = true) ||
            key.contains("livephoto", ignoreCase = true) ||
            key.contains("live_photo", ignoreCase = true) ||
            key.contains("multi_pic", ignoreCase = true) ||
            key.contains("multipic", ignoreCase = true)
        ) return true
        val n = clazz?.name ?: return false
        return n.contains("plugin.sns") ||
            n.contains("SnsPublishLivePhotoItem") ||
            n.contains("LivePhoto", ignoreCase = true)
    }

    /** 主进程判定：优先框架在 onModuleLoaded 给的进程名；绝不因反射失败在子进程里误装全套 hook */
    private fun isMainProcess(): Boolean {
        sProcessName?.let { return it == PKG_WECHAT }
        // 兜底：反射 ActivityThread.currentProcessName（隐藏 API，可能被拦）
        val fromAt = try {
            Class.forName("android.app.ActivityThread")
                .getDeclaredMethod("currentProcessName").invoke(null) as? String
        } catch (_: Throwable) {
            null
        }
        if (fromAt != null) return fromAt == PKG_WECHAT
        // 全部失败：宁可当主进程装 hook（保持旧行为），但打日志方便追查
        log(Log.WARN, TAG, "process name unavailable, assuming main process (legacy)")
        return true
    }

    /** 是否仍是「加载模块时的那个进程」：微信 fork 出的副本进程名不变但 PID 变了，据此识别并跳过 */
    private fun isMainPid(): Boolean = sMainPid <= 0 || Process.myPid() == sMainPid

    companion object {
        private const val TAG = "LivePhotoUnlock"
        private const val PKG_WECHAT = "com.tencent.mm"
        private const val CLS_CORE = "com.motion.core.LivePhotoCore"

        /** 模块加载时的 PID（fork 副本会继承该值但自身 PID 已变，用于识别副本） */
        @Volatile
        private var sMainPid = -1

        /** 实况包装类候选名（多版本混淆映射：8.0.77=wp.b / 8.0.76=qp.b / Play 8.0.72=fq.b） */
        private val WRAPPER_CANDIDATES = arrayOf("wp.b", "qp.b", "fq.b")

        private const val SP_TINKER_SHARE = "tinker_patch_share_config"
        private const val KEY_BOOTS_INSTALL = "tinker-boots-install-info"

        private const val MMKV_CLASS = "com.tencent.mmkv.MMKV"
        private const val MMKV_REPAIRER = "Repairer"
        private val ALL_REPAIRER_KEYS = arrayOf(
            "RepairerConfig_Chatting_C2C_Live_Preview_V2",
            "RepairerConfig_Chatting_C2C_Live_Send_V4",
            "RepairerConfig_Chatting_C2C_Live_Album_Auto_Enable",
            "RepairerConfig_Chatting_C2C_Live_Hevc_Soft_Encode",
            "RepairerConfig_SnsSaveLivePhoto",
            "RepairerConfig_SnsPublishLivePhoto",
            "RepairerConfig_SnsCheckSysLivePhoto",
            "RepairerConfig_SnsPreDownloadLivePhoto",
            "RepairerConfig_TextStatus_Gallery_LivePhoto_Enable",
        )

        private const val SP_SYSTEM_CONFIG = "system_config_prefs"
        private const val KEY_UIN = "default_uin"

        private const val KEY_EXPT_SEND = "clicfg_chatting_c2c_live_send_v4"
        private const val KEY_G6 = "clicfg_live_photo_extra_manufacturer"
        private const val KEY_WRITTEN_MARK = "_g6_written"
        private const val EXPT_ID_G6 = 99999
        private const val EXPT_ID_SEND = 100000

        private val PROJECTION = arrayOf("_id", "_data")

        /** 运动照片尾部检测窗口（MP4 一般 1~3 秒，几 MB 内；配合分块早停，实际读取通常远小于此值） */
        private const val TAIL_WINDOW = 12 * 1024 * 1024

        /** 运动照片尾部扫描的分块大小（每块多读 8 字节做跨块重叠） */
        private const val SCAN_CHUNK = 512 * 1024

        /** 运动照片检测结果缓存上限（条） */
        private const val LIVE_CACHE_MAX = 1024

        /** MediaStore 路径映射缓存 TTL 与上限 */
        private const val PATH_CACHE_TTL_MS = 60_000L
        private const val PATH_CACHE_MAX = 8000

        /** sVideoSource 上限（条） */
        private const val MAX_VIDEO_SOURCE = 64

        /** MMKV 实例缓存上限（条） */
        private const val MAX_MMKV_CACHE = 32

        /** fork 副本回收：扫描间隔（毫秒） */
        private const val FORK_REAPER_INTERVAL_MS = 180_000L

        /** fork 副本回收：只回收存活超过该时长的副本（秒），避免误杀刚 fork 的临时子进程 */
        private const val FORK_CHILD_MIN_AGE_SEC = 60.0

        /** fork 副本回收：允许保留的最新同名副本数（超出部分按最老优先回收） */
        private const val FORK_CHILD_MAX = 2

        private const val VAL_BASE64_ONE = "MQ=="

        /** Intent 脱敏 byte[] 存储的前缀 key（列表） */
        private const val PARCEL_BLOB_PREFIX = "__lp_blob_"

        /** 单对象 Parcelable 脱敏的前缀 key */
        private const val PARCEL_BLOB1_PREFIX = "__lp_blob1_"

        private fun exptJson(exptId: Int, key: String): String =
            "{\"ExptId\":$exptId,\"GroupId\":0,\"ExptSequence\":1,\"Priority\":1,\"NeedReport\":0," +
                "\"StartTime\":0,\"EndTime\":0,\"ExptType\":4,\"SvrType\":1,\"ExptCheckSum\":\"\"," +
                "\"Args\":[{\"Key\":\"$key\",\"Val\":\"$VAL_BASE64_ONE\"}]}"
    }
}
