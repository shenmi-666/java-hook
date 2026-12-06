local D, Q = gg.TYPE_DWORD, gg.TYPE_QWORD
local PAD_OFF = 0x5B800

local ISVIP_OFF = 0x2E9E7F8   -- isVip 的 ArtMethod 相对 imageBase 偏移
local ISVIP_JNI = 0x556F0     -- isVip 的 JNI 函数在 so 内偏移

local function hasBit(v, m)
    return math.floor(v / m) % 2 == 1
end

local function rdQ(a)
    local ok,t = pcall(gg.getValues, {{address=a, flags=Q}})
    if ok and t and t[1] then return t[1].value end
end

local function rdD(a)
    local ok,t = pcall(gg.getValues, {{address=a, flags=D}})
    if ok and t and t[1] then return t[1].value % 0x100000000 end
end

-- [1] soBase
local soBase
for _,r in ipairs(gg.getRangesList("libdragoncore.so")) do
    if not soBase or r.start < soBase then soBase = r.start end
end
if not soBase then return end

-- [2] imageBase
local imageBase, imageEnd
for _,r in ipairs(gg.getRangesList()) do
    local n = r.name or ""
    if n:find("base.art",1,true) then
        local sz = r["end"]-r.start
        if sz > 0x1000000 and sz < 0x8000000 and not imageBase then
            imageBase = r.start; imageEnd = r["end"]
        end
    end
end
if not imageBase then return end

-- [3] 快路径：直接拿 isVip 的 ArtMethod
local am
do
    local a    = imageBase + ISVIP_OFF
    local data = rdQ(a + 0x10)
    local af   = rdD(a + 4)
    if data == soBase + ISVIP_JNI and af and hasBit(af, 0x100) then
        am = a
    end
end

-- [4] 兜底：全扫 image，只认 isVip 的 data_ 值
if not am then
    local wantLo = soBase + ISVIP_JNI
    local wantHi = wantLo + 1   -- 只匹配这一个值
    local BATCH = 4096
    local req = {}
    for i=1,BATCH do req[i]={address=0,flags=Q} end
    local totalQ = (imageEnd-imageBase)//8
    local done, t0 = 0, os.clock()
    while done < totalQ do
        local base = imageBase + done*8
        for i=1,BATCH do
            local a = base + (i-1)*8
            req[i].address = (a < imageEnd) and a or imageBase
        end
        local ok, res = pcall(gg.getValues, req)
        if ok and res then
            for i=1,#res do
                local v = res[i].value
                if v >= wantLo and v < wantHi and res[i].address < imageEnd then
                    local cand = res[i].address - 0x10
                    local af = rdD(cand + 4)
                    if af and hasBit(af, 0x100) then
                        am = cand
                        break
                    end
                end
            end
        end
        if am then break end
        done = done + BATCH
        if os.clock()-t0 > 240 then break end
    end
end

if not am then return end

-- [5] stub
local STUB = soBase + PAD_OFF
local code = { 0x18000020, 0xD65F03C0, 0x00000001 }
local wrt = {}
for i,w in ipairs(code) do wrt[i] = {address=STUB+(i-1)*4, flags=D, value=w} end
gg.setValues(wrt)

local okc = 0
for i,w in ipairs(code) do
    if rdD(STUB+(i-1)*4) == w then okc = okc + 1 end
end
if okc < 3 then return end

-- [6] 改 entry
local orig = rdQ(am + 0x18)
gg.setValues({{address = am + 0x18, flags = Q, value = STUB}})
if rdQ(am + 0x18) ~= STUB then return end

-- [7] 只打印两个地址
local dc = rdD(am + 0x00)
print(string.format("dc    = 0x%X", dc))
print(string.format("isVip = 0x%X", am))

-- [8] 控制接口
_G.FQ_SETRET = function(v)
    gg.setValues({{address = STUB + 8, flags = D, value = v % 0x100000000}})
end
_G.FQ_UNHOOK = function()
    gg.setValues({{address = am + 0x18, flags = Q, value = orig}})
end
_G.FQ_GET = function()
    print(string.format("retval = 0x%X", rdD(STUB + 8) or 0))
end




--参考了这个frida的js脚本

--[[Java.perform(function() {
    // Hook isVip 方法
    var PrivilegeManager = Java.use("com.dragon.read.component.biz.impl.privilege.PrivilegeManager");
    
    // 替换 isVip() 方法，始终返回 true
    PrivilegeManager.isVip.implementation = function() {
        console.log("[Frida] isVip() hooked, returning true");
        return true;
    };
    
    // 替换 isNoAd(String) 方法，始终返回 true
    PrivilegeManager.isNoAd.overload('java.lang.String').implementation = function(str) {
        console.log("[Frida] isNoAd() hooked, param: " + str + ", returning true");
        return true;
    };
    
    console.log("已是会员");
});
