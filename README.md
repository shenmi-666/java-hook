# gg-artmethod-hook

GameGuardian Lua 脚本，不依赖 Frida，直接改写 ART 的 `ArtMethod` 结构完成 Java 方法替换。

## 为什么不用 Frida

Frida 需要 ptrace 注入 + gadget/spawn，进程里会多出线程、端口、`frida-server` 进程这些痕迹，在带反调试的样本上成本很高。

改 `ArtMethod` 是纯内存写：不注入、不起新线程、不改文件，进程里什么都没多出来。

## 定位流程

### 1. 找 so 基址

```lua
for _,r in ipairs(gg.getRangesList("libxxx.so")) do
    if not soBase or r.start < soBase then soBase = r.start end
end
```

同一个 so 通常映射多段，取最小的 `start` 就是基址。

### 2. 找 ART boot image 基址

```lua
for _,r in ipairs(gg.getRangesList()) do
    local n = r.name or ""
    if n:find("base.art", 1, true) then
        local sz = r["end"] - r.start
        if sz > 0x1000000 and sz < 0x8000000 then
            imageBase = r.start; imageEnd = r["end"]
        end
    end
end
```

按名字含 `base.art` + 尺寸落在 16MB~128MB 双重条件筛，避免误匹配到别的映射。

### 3. 快路径：按偏移直取

`ArtMethod` 在 arm64 非 debuggable 镜像上的关键字段：

| 偏移 | 字段 | 说明 |
|---|---|---|
| `+0x00` | `declaring_class_` | 声明类 |
| `+0x04` | `access_flags_` | 访问标志 |
| `+0x10` | `data_` | native 方法存 JNI 函数指针 |
| `+0x18` | `entry_point_from_quick_compiled_code_` | 实际执行入口 |

判据两条同时成立才认：

```lua
data == soBase + ISVIP_JNI        -- data_ 指向目标 so 内的 JNI 实现
and hasBit(af, 0x100)             -- access_flags_ 带 ACC_NATIVE
```

`0x100` 是 `ACC_NATIVE`。只看 `data_` 值不够，别的字段也可能凑巧相等。

### 4. 兜底：全 image 扫

偏移表对不上时（换版本、被加固改过布局）走这条：

按 8 字节步进扫整个 image，只匹配 `data_` **那一个值**（`wantLo <= v < wantLo + 1`），命中后回退 `0x10` 得到 `ArtMethod` 起点，再校验 `access_flags_`。

扫的时候按 4096 项一批 `gg.getValues`，240 秒超时自动放弃。一次性发几十万个请求会直接把 GG 卡死，必须分批。

## 改 entry

在 so 的 padding 区写一段 stub：

```asm
mov w0, #1      ; 18000020  → 返回 1
ret             ; D65F03C0
                ; 00000001  → 返回值槽
```

然后把 `ArtMethod + 0x18` 指向 stub 起点。方法一被调用就跳过来，`w0` 就是返回值。

写完后会读回三次校验（`okc < 3` 则放弃），确认三段都写进去了才改 entry。

## 控制接口

| 函数 | 作用 |
|---|---|
| `FQ_SETRET(v)` | 改 stub 里的立即数，控制返回什么 |
| `FQ_UNHOOK()` | 把 `+0x18` 恢复成原始 entry |
| `FQ_GET()` | 读当前返回值 |

修改前会先把原始 entry 存进 `orig`，随时可逆。

## 风险

- `ArtMethod` 布局随 Android 版本变。`+0x10` / `+0x18` 这两组偏移在 Android 14+ 有调整，脚本里的常量是按特定版本标的，换版本必须重新确认。
- 改了不恢复就退出，下次类加载可能崩在解释器里。
- 只对已经加载过的类有效，冷启动时目标方法还没解析出来，会走兜底扫描，速度慢几十倍。

## 参考

脚本末尾附了一段等效的 Frida 实现，用 `Java.use("...").isVip.implementation` 直接改，逻辑等价但依赖注入。放在这里是为了对照「Java 层 hook」和「ArtMethod 层改写」两套思路的差别。
