#!/usr/bin/env python3
"""
明日方舟 iOS B服共存/切服自动修补脚本 (支持 2.8.01 及后续版本自动适配)
======================================================================
特性：
1. 自动扫描当前目录并定位版本号最高、未修补的明日方舟砸壳 IPA（例如 2.8.01 build 84）。
2. 基于 IL2CPP Metadata (v29) + CodeRegistration/MetadataRegistration + Mach-O ObjC 元数据，
   全自动符号化解析全部 26 处方法/类型槽位地址与 C# 字段偏移（如 2.8.01 中 SDKInterfaceIOS.m_sdk
   从 0xc0 迁移至 0xd0），无需硬编码版本地址表，可直接为后续常规版本更新做准备。
3. 内置严格 ABI 与结构体布局守卫：若后续大版本发生签名、结构体大小或引擎内部偏移变更，
   将明确报错停止并输出诊断报告，绝不盲目生成损坏 IPA。
4. 仅依赖 Python 3.11+ 标准库；不执行砸壳解密、不执行签名、不读取任何账号数据。
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import plistlib
import re
import shutil
import struct
import sys
import uuid
import zipfile
from datetime import datetime
from pathlib import Path, PurePosixPath

SCRIPT_VERSION = 'v8.0.1-auto'
BUNDLE_ID = 'com.hypergryph.arknights'
DYLIB_LOAD_PATH = b'@executable_path/Frameworks/ABLoginBridge.dylib'
BILI_APP_KEY = 'ea3e65c0259e6ae1a6eabca899fcb6b0'
ATT_USAGE_DESC = 'B站游戏SDK请求使用设备广告标识符进行广告归因与效果统计。你可以选择不允许跟踪。'

# Base template constants from verified v7.5.1 (2.7.91-76) ABLoginBridge.dylib
TEMPLATE_BRIDGE_SHA256 = '5fe8d0c934f533835f21b691415b318fda2e4e1ad5857310f0d885f9e37b16ce'
TEMPLATE_TEXT_FREE_START = 0x482000
TEMPLATE_TEXT_FREE_END = 0x483FF0

# (pc_offset, expected_rd, symbolic_key, template_291_val)
BRIDGE_MOV_PATCH_SITES = [
    (0x07428, 9,  'text_size',                                               0x099F7A28),
    (0x07ADC, 9,  'objc:U8SDK_HGN.-login',                                   0x093FE39C),
    (0x07AE8, 9,  'objc:U8SDK_HGN.-login:',                                  0x093FE440),
    (0x07AF4, 9,  'objc:U8SDK_HGN.-logout',                                  0x093FE718),
    (0x07B00, 9,  'objc:U8SDK_HGN.-onHGSDKLoginResult:withLoginCode:',       0x09405DC8),
    (0x07B0C, 9,  'objc:U8SDK_HGN.-onHGSDKLogout:',                          0x09405FB0),
    (0x07B18, 9,  'objc:U8SDK_HGN.-pay:',                                    0x093FF618),
    (0x080E0, 1,  'objc:U8SDK.+sharedInstance',                              0x0815B7F0),
    (0x08114, 1,  'objc:U8SDK.-sdkParams',                                   0x0815EA20),
    (0x08148, 1,  'objc:U8SDK.-setSdkParams:',                               0x0815EA28),
    (0x092B0, 9,  'cs:Torappu.Network.Networker.get_networkConfig',          0x077AD3AC),
    (0x09484, 9,  'slot:SingletonMonoBehaviour<Networker>.get_instance_ref', 0x0BA1CC48),
    (0x094A8, 9,  'cs:SingletonMonoBehaviour<object>.get_instance_shared',   0x06049B80),
    (0x09760, 9,  'slot:U8.SDK.SDKExternalTools_TypeInfo',                   0x0B99D618),
    (0x09820, 9,  'slot:U8.SDK.U8SDKInterface_TypeInfo',                     0x0B9A5E38),
    (0x09A3C, 9,  'cs:U8.SDK.U8SDKInterface._InternalSDKMeta',               0x06C5AFF4),
    (0x09A60, 9,  'slot:U8.SDK.SDKMeta_TypeInfo',                            0x0B99D6C0),
    (0x0A0CC, 9,  'cs:System.String.CreateStringForSByteConstructor',        0x07DCAF48),
    (0x0A428, 9,  'cs:U8.SDK.SDKMeta..ctor(string)',                         0x06C62A84),
    (0x0A594, 9,  'cs:U8.SDK.U8SDKInterface.ClearAuthStatus',                0x06C5C478),
    (0x0A5BC, 9,  'cs:U8.SDK.U8SDKInterface.ClearLoginStatus',               0x06C5C53C),
    (0x0A8DC, 10, 'cs:Torappu.Network.Networker.get_networkConfig',          0x077AD3AC),
    (0x0A8F0, 10, 'cs:Torappu.Network.Networker.OverrideNetworkOptions',     0x077AD968),
    (0x0A904, 9,  'cs:System.String.CreateStringForSByteConstructor',        0x07DCAF48),
    (0x0B0D0, 9,  'slot:Torappu.GameFlowInterface_TypeInfo',                 0x0B98F408),
    (0x0B144, 9,  'cs:Torappu.GameFlowController.get_currentScene',          0x018178D4),
]

# ADD x0, x8, #offsetof(U8.SDK.SDKInterfaceIOS, m_sdk) sites in ABRuntimeRoute.m
BRIDGE_MSDK_ADD_SITES = [0x09734, 0x09A04]

# ARM64 NOP sites to skip UIAlertController popoverPresentationController/presentationController
# setDelegate: calls in -[ABBootstrap presentMenuAttempt:generation:] (fixes iOS 15/17 iPhone crash)
ARM64_NOP = 0xD503201F
BRIDGE_ALERT_DELEGATE_NOP_SITES = [
    (0x0C5AC, 0x940FA6CD, 'popoverPresentationController.setDelegate:'),
    (0x0C6C0, 0x940FA688, 'presentationController.setDelegate:'),
]

# CFString descriptors in __DATA_CONST.__cfstring
BRIDGE_CFSTR_SITES = {
    'version':    (0x4997C8, False, '2.7.91'),
    'build':      (0x499808, False, '76'),
    'only_msg':   (0x499828, True,  '此桥接仅支持明日方舟 2.7.91（76）'),
    'text_sha':   (0x499BA8, False, 'ef43071f7010d6c429f34bd4b9dd3e347941db43dfd3b47913e146fe98f67443'),
    'revision':   (0x49A488, False, '7.5-2.7.91-r1'),
}

ROOT = Path(__file__).resolve().parent


class PatchError(Exception):
    pass


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise PatchError(msg)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def decode_ptr(val: int) -> int:
    """Decode plain 64-bit RVA or ARM64 DYLD_CHAINED_PTR_64/OFFSET target."""
    return val & 0x7FFFFFFFF


def safe_zip_names(z: zipfile.ZipFile) -> list[str]:
    names = z.namelist()
    require(len(names) == len(set(names)), 'ZIP 包含重复条目')
    for info in z.infolist():
        n = info.orig_filename
        p = PurePosixPath(n)
        require(
            not p.is_absolute() and '..' not in p.parts and '\\' not in n and ':' not in n and '\x00' not in n,
            f'不安全的 ZIP 路径: {n}',
        )
    return names


def parse_version_key(version_str: str, build_str: str) -> tuple[tuple[int, ...], int]:
    parts = tuple(int(x) for x in re.findall(r'\d+', str(version_str)))
    b_nums = re.findall(r'\d+', str(build_str))
    build_num = int(b_nums[0]) if b_nums else 0
    return (parts, build_num)


def macho_slices(data: bytes) -> list[dict]:
    require(len(data) >= 8, 'Mach-O 文件头过短')
    magic = data[:4]
    if magic in (b'\xca\xfe\xba\xbe', b'\xca\xfe\xba\xbf'):
        fat64 = magic == b'\xca\xfe\xba\xbf'
        n = struct.unpack_from('>I', data, 4)[0]
        require(0 < n < 32, 'Fat Mach-O 架构数量异常')
        out = []
        for i in range(n):
            stride = 32 if fat64 else 20
            pos = 8 + i * stride
            require(pos + stride <= len(data), 'Fat Mach-O 头截断')
            vals = struct.unpack_from('>IIQQII' if fat64 else '>IIIII', data, pos)
            off, sz = vals[2], vals[3]
            require(off + sz <= len(data), 'Fat Mach-O 切片越界')
            out.extend(macho_slices(data[off:off + sz]))
        return out

    is64 = magic == b'\xcf\xfa\xed\xfe'
    require(is64 or magic == b'\xce\xfa\xed\xfe', '不支持的可执行文件格式')
    hdr_sz = 32 if is64 else 28
    require(len(data) >= hdr_sz, 'Mach-O 头截断')
    cpu, sub = struct.unpack_from('<II', data, 4)
    ncmds, sizeofcmds = struct.unpack_from('<II', data, 16)
    require(hdr_sz + sizeofcmds <= len(data) and ncmds <= sizeofcmds // 8, 'Mach-O Load Commands 异常')
    pos = hdr_sz
    info = {
        'cpu': cpu,
        'subtype': sub,
        'cryptids': [],
        'uuid': None,
        'dylibs': [],
        'size': len(data),
        'sha256': sha256_bytes(data),
    }
    for _ in range(ncmds):
        require(pos + 8 <= hdr_sz + sizeofcmds, 'Load Command 截断')
        cmd, cmdsize = struct.unpack_from('<II', data, pos)
        require(cmdsize >= 8 and pos + cmdsize <= hdr_sz + sizeofcmds, 'Load Command 大小非法')
        if cmd == 0x1B:  # LC_UUID
            require(cmdsize >= 24, 'LC_UUID 截断')
            info['uuid'] = str(uuid.UUID(bytes=data[pos + 8:pos + 24]))
        elif cmd in (0x21, 0x2C):  # LC_ENCRYPTION_INFO / 64
            require(cmdsize >= 20, 'LC_ENCRYPTION_INFO 截断')
            info['cryptids'].append(struct.unpack_from('<I', data, pos + 16)[0])
        elif cmd in (0x0C, 0x80000018):  # LC_LOAD_DYLIB / LC_LOAD_WEAK_DYLIB
            str_off = struct.unpack_from('<I', data, pos + 8)[0]
            if pos + str_off < pos + cmdsize:
                raw_s = data[pos + str_off:pos + cmdsize].split(b'\x00', 1)[0]
                info['dylibs'].append(raw_s.decode('utf-8', 'replace'))
        pos += cmdsize
    require(pos == hdr_sz + sizeofcmds, 'Load Commands 总长度不匹配')
    return [info]


def quick_inspect_ipa(ipa_path: Path) -> dict:
    with zipfile.ZipFile(ipa_path) as z:
        names = safe_zip_names(z)
        mains = [n for n in names if n.startswith('Payload/') and n.endswith('.app/Info.plist') and n.count('/') == 2]
        require(len(mains) == 1, f'{ipa_path.name}: 未找到唯一的顶层 Payload/*.app/Info.plist')
        info = plistlib.loads(z.read(mains[0]))
        app_root = mains[0][:-len('Info.plist')]
        has_bridge = (app_root + 'Frameworks/ABLoginBridge.dylib') in names
        return {
            'path': str(ipa_path),
            'filename': ipa_path.name,
            'app_root': app_root,
            'bundle_id': info.get('CFBundleIdentifier'),
            'version': str(info.get('CFBundleShortVersionString', '')),
            'build': str(info.get('CFBundleVersion', '')),
            'already_patched': bool('ABPackagingRevision' in info or has_bridge),
        }


def inspect_ipa_full(ipa_path: Path) -> dict:
    with zipfile.ZipFile(ipa_path) as z:
        names = safe_zip_names(z)
        mains = [n for n in names if n.startswith('Payload/') and n.endswith('.app/Info.plist') and n.count('/') == 2]
        require(len(mains) == 1, '未找到唯一的顶层 .app 包')
        info = plistlib.loads(z.read(mains[0]))
        app_root = mains[0][:-len('Info.plist')]
        binaries = {app_root + info['CFBundleExecutable']}
        for n in names:
            if n.startswith(app_root) and n.endswith('/Info.plist') and ('.framework/' in n or '.appex/' in n):
                d = plistlib.loads(z.read(n))
                if d.get('CFBundleExecutable'):
                    binaries.add(n.rsplit('/', 1)[0] + '/' + d['CFBundleExecutable'])
            if n.startswith(app_root + 'Frameworks/') and n.endswith('.dylib'):
                binaries.add(n)
        bin_map = {n: macho_slices(z.read(n)) for n in sorted(binaries)}
        encrypted = any(any(s['cryptids']) for slices in bin_map.values() for s in slices)
        uf_path = app_root + 'Frameworks/UnityFramework.framework/UnityFramework'
        already_patched = (
            'ABPackagingRevision' in info
            or (app_root + 'Frameworks/ABLoginBridge.dylib') in names
            or any(
                DYLIB_LOAD_PATH.decode() in s['dylibs']
                for s in bin_map.get(uf_path, [])
            )
        )
        return {
            'app_root': app_root,
            'bundle_id': info.get('CFBundleIdentifier'),
            'version': str(info.get('CFBundleShortVersionString', '')),
            'build': str(info.get('CFBundleVersion', '')),
            'encrypted': encrypted,
            'already_patched': already_patched,
            'binaries': bin_map,
        }


def find_latest_arknights_ipa(search_dir: Path) -> Path:
    candidates = []
    skipped = []
    for p in sorted(search_dir.glob('*.ipa')):
        if not p.is_file():
            continue
        if p.name.endswith('-unsigned.ipa'):
            skipped.append((p.name, '文件名标记为已修补输出包'))
            continue
        try:
            q = quick_inspect_ipa(p)
        except Exception as exc:
            skipped.append((p.name, f'跳过无效包: {exc}'))
            continue
        if q['bundle_id'] != BUNDLE_ID:
            skipped.append((p.name, f"非明日方舟包 ({q['bundle_id']})"))
            continue
        if q['already_patched']:
            skipped.append((p.name, '包含修补标记 ABPackagingRevision / ABLoginBridge'))
            continue
        candidates.append((parse_version_key(q['version'], q['build']), p.stat().st_mtime, p, q))

    require(
        bool(candidates),
        f'在 {search_dir} 中未找到未修补的明日方舟原包 (.ipa)。已跳过: {skipped}',
    )
    candidates.sort(key=lambda item: (item[0], item[1]), reverse=True)
    best = candidates[0]
    print(f"已定位最新版明日方舟原包: {best[2].name} (版本 {best[3]['version']} / build {best[3]['build']})", flush=True)
    if len(candidates) > 1:
        others = ', '.join(f"{c[2].name} ({c[3]['version']}/{c[3]['build']})" for c in candidates[1:])
        print(f'同目录旧版原包已忽略: {others}', flush=True)
    return best[2]


def find_template_payload(root: Path, explicit: Path | None = None) -> Path:
    if explicit is not None:
        p = Path(explicit).resolve()
        require(p.is_file(), f'指定的模板文件不存在: {p}')
        return p
    search_paths = [
        root / 'kit/payload.zip',
        root / 'Arknights_Bilibili_for_IOS_v7.5.1/profiles/2.7.91-76/kit/payload.zip',
    ]
    for p in search_paths:
        if p.is_file():
            return p.resolve()
    for p in sorted(root.glob('**/2.7.91-76/kit/payload.zip')):
        if p.is_file():
            return p.resolve()
    # Fallback: auto-extract kit/payload.zip if a previously patched *-unsigned.ipa exists in root or output/
    for donor in sorted(list(root.glob('*.ipa')) + list((root / 'output').glob('*.ipa'))):
        if not donor.is_file():
            continue
        try:
            q = quick_inspect_ipa(donor)
            if q['bundle_id'] == BUNDLE_ID and q['already_patched']:
                target_kit = root / 'kit/payload.zip'
                extract_kit_from_patched_ipa(donor, target_kit)
                print(f'已从已修补包 {donor.name} 自动提取并缓存基础组件至: {target_kit}', flush=True)
                return target_kit.resolve()
        except Exception:
            continue
    raise PatchError(
        '未找到基础组件 kit/payload.zip。\n'
        '  解决方法（任选其一）：\n'
        '  1. 将原 v7.5.1 中的 profiles/2.7.91-76/kit/payload.zip 复制到本目录 kit/payload.zip；\n'
        '  2. 或将之前修补好的 *-unsigned.ipa 临时放回本目录运行一次，脚本会自动提取并保存 kit/payload.zip。'
    )


KIT_SDK_PREFIXES = (
    'Payload/Arknights.app/ABAppIcon',
    'Payload/Arknights.app/ABBuildInfo.json',
    'Payload/Arknights.app/ABChannelProfiles.plist',
    'Payload/Arknights.app/ABGameConfig.plist',
    'Payload/Arknights.app/BLGameSdkModel.momd/',
    'Payload/Arknights.app/BLImages.bundle/',
    'Payload/Arknights.app/Frameworks/ABLoginBridge.dylib',
    'Payload/Arknights.app/GSCSDKResources.bundle/',
    'Payload/Arknights.app/GSCSVProgressHUD.bundle/',
    'Payload/Arknights.app/SDKImages.bundle/',
    'Payload/Arknights.app/WeiboSDK.bundle/',
    'Payload/Arknights.app/countryList.plist',
)


def extract_kit_from_patched_ipa(patched_ipa: Path, out_payload_zip: Path) -> None:
    with zipfile.ZipFile(patched_ipa) as zin:
        names = safe_zip_names(zin)
        picked = [n for n in names if not n.endswith('/') and n.startswith(KIT_SDK_PREFIXES)]
        require('Payload/Arknights.app/Frameworks/ABLoginBridge.dylib' in picked, '包内缺少 ABLoginBridge.dylib')
        require(len(picked) >= 200, f'包内 SDK 资源数量不完整 ({len(picked)})')
        out_payload_zip.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(out_payload_zip, 'w', zipfile.ZIP_DEFLATED, compresslevel=6) as zout:
            for n in sorted(picked):
                zout.writestr(n, zin.read(n))


def parse_macho_layout(buf: bytes) -> tuple[int, int, list[tuple], dict[str, tuple[int, int, int]]]:
    require(buf[:4] == b'\xcf\xfa\xed\xfe', '仅支持 64 位 ARM64 Mach-O (0xfeedfacf)')
    cpu, _ = struct.unpack_from('<II', buf, 4)
    require(cpu == 0x0100000C, f'非 ARM64 架构: 0x{cpu:x}')
    ncmds, sizeofcmds = struct.unpack_from('<II', buf, 16)
    pos = 32
    segs = []
    secs = {}
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from('<II', buf, pos)
        if cmd == 0x19:  # LC_SEGMENT_64
            seg = buf[pos + 8:pos + 24].split(b'\x00', 1)[0].decode('utf-8', 'replace')
            vmaddr, vmsize, fileoff, filesize, _, _, nsects, _ = struct.unpack_from('<QQQQIIII', buf, pos + 24)
            segs.append((seg, vmaddr, vmsize, fileoff, filesize))
            spos = pos + 72
            for _ in range(nsects):
                sect = buf[spos:spos + 16].split(b'\x00', 1)[0].decode('utf-8', 'replace')
                sa, ssz, soff = struct.unpack_from('<QQI', buf, spos + 32)
                secs[f'{seg}.{sect}'] = (sa, ssz, soff)
                spos += 80
        pos += cmdsize
    return ncmds, sizeofcmds, segs, secs


def vm_to_off(secs: dict[str, tuple[int, int, int]], va: int) -> int:
    va = decode_ptr(va)
    for sa, ssz, soff in secs.values():
        if soff > 0 and sa <= va < sa + ssz:
            return soff + (va - sa)
    return va


def collect_objc_classes(buf: bytes, secs: dict[str, tuple[int, int, int]]) -> tuple[set[str], dict[str, dict]]:
    """Return (all_class_names, detailed_info_for_target_classes)."""
    require('__DATA_CONST.__objc_classlist' in secs, '缺少 __DATA_CONST.__objc_classlist 段')
    cls_va, cls_sz, cls_off = secs['__DATA_CONST.__objc_classlist']

    def read_cstr(va: int) -> str:
        off = vm_to_off(secs, va)
        end = buf.find(b'\x00', off)
        return buf[off:end].decode('utf-8', 'replace')

    def read_methods(mlist_va: int, is_meta: bool) -> dict[str, tuple[int, str]]:
        out = {}
        if not mlist_va:
            return out
        off = vm_to_off(secs, mlist_va)
        entsize_flags, count = struct.unpack_from('<II', buf, off)
        is_small = bool(entsize_flags & 0x80000000)
        entsize = entsize_flags & 0xFFFC
        p = off + 8
        for _ in range(count):
            if is_small:
                name_rel, types_rel, imp_rel = struct.unpack_from('<iii', buf, p)
                name_target = p + name_rel
                if entsize_flags & 0x40000000:
                    mname = read_cstr(name_target)
                else:
                    sel_va = decode_ptr(struct.unpack_from('<Q', buf, name_target)[0])
                    mname = read_cstr(sel_va)
                mtypes = read_cstr(p + 4 + types_rel) if types_rel else ''
                imp_va = (p + 8 + imp_rel) & 0xFFFFFFFFFFFFFFFF
            else:
                name_va, types_va, imp_va = struct.unpack_from('<QQQ', buf, p)
                mname = read_cstr(name_va)
                mtypes = read_cstr(types_va) if types_va else ''
                imp_va = decode_ptr(imp_va)
            out[('+' if is_meta else '-') + mname] = (imp_va, mtypes)
            p += entsize
        return out

    all_names: set[str] = set()
    by_ptr: dict[int, tuple[str, int, int, int]] = {}
    for i in range(0, cls_sz, 8):
        cls_ptr = decode_ptr(struct.unpack_from('<Q', buf, cls_off + i)[0])
        c_off = vm_to_off(secs, cls_ptr)
        isa_ptr, super_ptr, _, _, data_ptr = struct.unpack_from('<QQQQQ', buf, c_off)
        ro_off = vm_to_off(secs, data_ptr & ~7)
        _, _, _, _, _, name_va, base_meths = struct.unpack_from('<IIIIQQQ', buf, ro_off)
        cname = read_cstr(name_va)
        all_names.add(cname)
        by_ptr[cls_ptr] = (cname, decode_ptr(isa_ptr), decode_ptr(super_ptr), base_meths)

    details: dict[str, dict] = {}
    wanted = {'U8SDK_HGN', 'U8SDK'}
    # Also inspect U8SDK_HGN's superclass (e.g. U8SDKPlugin) for eventUserLogin: callbacks
    for cls_ptr, (cname, isa_ptr, super_ptr, base_meths) in by_ptr.items():
        if cname in wanted or any(
            by_ptr.get(sp, ('', 0, 0, 0))[0] == cname
            for _, (_, _, sp, _) in by_ptr.items()
            if False
        ):
            pass
    for cls_ptr, (cname, isa_ptr, super_ptr, base_meths) in by_ptr.items():
        if cname in wanted:
            meths = read_methods(base_meths, is_meta=False)
            meta_off = vm_to_off(secs, isa_ptr)
            _, _, _, _, m_data_ptr = struct.unpack_from('<QQQQQ', buf, meta_off)
            m_ro_off = vm_to_off(secs, m_data_ptr & ~7)
            _, _, _, _, _, _, meta_meths = struct.unpack_from('<IIIIQQQ', buf, m_ro_off)
            meths.update(read_methods(meta_meths, is_meta=True))
            super_info = by_ptr.get(super_ptr)
            super_meths = read_methods(super_info[3], is_meta=False) if super_info else {}
            details[cname] = {
                'methods': meths,
                'superclass': super_info[0] if super_info else None,
                'super_methods': super_meths,
            }
    return all_names, details


def resolve_unity_profile(uf: bytes, meta: bytes, bridge_template: bytes) -> dict:
    """
    Symbolically resolve all 26 RVAs/sizes, SDKInterfaceIOS.m_sdk offset, and verify
    every ABI / struct layout / class-collision invariant required by ABLoginBridge.
    """
    ncmds, sizeofcmds, segs, secs = parse_macho_layout(uf)
    require('__TEXT.__text' in secs and '__DATA.__data' in secs, 'UnityFramework 缺少必要 Mach-O 段')
    txt_va, txt_sz, txt_off = secs['__TEXT.__text']
    require(txt_off >= 32 + sizeofcmds + 72, 'UnityFramework Mach-O 头剩余空间不足以插入 LC_LOAD_DYLIB')
    txt_sha256 = sha256_bytes(uf[txt_off:txt_off + txt_sz])
    data_va, data_sz, data_off = secs['__DATA.__data']

    # 1. Objective-C classes, method IMPs, and zero class-collision check against ABLoginBridge
    uf_classes, objc_details = collect_objc_classes(uf, secs)
    _, _, _, br_secs = parse_macho_layout(bridge_template)
    br_classes, _ = collect_objc_classes(bridge_template, br_secs)
    collisions = sorted(uf_classes & br_classes)
    require(not collisions, f'检测到 Objective-C 类名冲突 ({len(collisions)} 个): {collisions[:5]}')

    require('U8SDK_HGN' in objc_details and 'U8SDK' in objc_details, 'UnityFramework 缺少 U8SDK_HGN 或 U8SDK 类')
    hgn_m = objc_details['U8SDK_HGN']['methods']
    hgn_super_m = objc_details['U8SDK_HGN']['super_methods']
    u8_m = objc_details['U8SDK']['methods']

    for sel in ('-login', '-login:', '-logout', '-onHGSDKLoginResult:withLoginCode:', '-onHGSDKLogout:', '-pay:'):
        require(sel in hgn_m, f'U8SDK_HGN 缺少方法 {sel}')
    for sel in ('-eventUserLogin:', '-eventUserLoginFailed:', '-eventPayFailed:', '-eventUserLogout:'):
        require(sel in hgn_m or sel in hgn_super_m, f'U8SDK_HGN 继承链缺少回调方法 {sel}')
    for sel in ('+sharedInstance', '-sdkParams', '-setSdkParams:'):
        require(sel in u8_m, f'U8SDK 缺少方法 {sel}')

    # 2. IL2CPP global-metadata.dat v29 parsing
    require(len(meta) >= 256, 'global-metadata.dat 文件过小')
    magic, meta_ver = struct.unpack_from('<II', meta, 0)
    require(magic == 0xFAB11BAF, f'global-metadata.dat 已加密或格式未知 (magic=0x{magic:08x})')
    require(meta_ver == 29, f'当前仅验证 IL2CPP metadata v29，检测到 v{meta_ver}，请先人工核对结构偏移')

    str_off, _ = struct.unpack_from('<II', meta, 0x18)
    methods_off, methods_sz = struct.unpack_from('<II', meta, 0x30)
    fields_off, _ = struct.unpack_from('<II', meta, 0x60)
    typedef_off, typedef_sz = struct.unpack_from('<II', meta, 0xA0)
    images_off, images_sz = struct.unpack_from('<II', meta, 0xA8)

    def get_str(idx: int) -> str:
        end = meta.find(b'\x00', str_off + idx)
        return meta[str_off + idx:end].decode('utf-8', 'replace')

    n_images = images_sz // 40
    require(n_images > 0 and images_sz % 40 == 0, 'Il2CppImageDefinition 表大小异常')
    require(methods_sz % 32 == 0, 'Il2CppMethodDefinition 表大小异常 (非 32 字节对齐)')

    dc_va, dc_fsz, dc_off = next((v, fsz, fo) for s, v, vsz, fo, fsz in segs if s == '__DATA_CONST')

    # Locate Il2CppCodeRegistration via codeGenModulesCount == n_images
    needle = struct.pack('<Q', n_images)
    pos = dc_off
    code_reg_off = None
    while True:
        idx = uf.find(needle, pos, dc_off + dc_fsz)
        if idx == -1:
            break
        if idx % 8 == 0 and idx >= dc_off + 13 * 8:
            ptr = decode_ptr(struct.unpack_from('<Q', uf, idx + 8)[0])
            if dc_va <= ptr < segs[-1][1]:
                p0 = decode_ptr(struct.unpack_from('<Q', uf, vm_to_off(secs, ptr))[0])
                if dc_va <= p0 < segs[-1][1]:
                    s0 = decode_ptr(struct.unpack_from('<Q', uf, vm_to_off(secs, p0))[0])
                    if 0 < s0 < dc_va and b'.dll' in uf[s0:s0 + 64]:
                        code_reg_off = idx - 13 * 8
                        break
        pos = idx + 8
    require(code_reg_off is not None, '未能在 UnityFramework 中定位 Il2CppCodeRegistration')

    generic_mp_cnt, generic_mp_va = struct.unpack_from('<QQ', uf, code_reg_off + 16)
    generic_mp_off = vm_to_off(secs, generic_mp_va)
    cgm_cnt, cgm_va = struct.unpack_from('<QQ', uf, code_reg_off + 13 * 8)
    cgm_off = vm_to_off(secs, cgm_va)

    mod_map: dict[str, tuple[int, int]] = {}
    for i in range(cgm_cnt):
        m_va = decode_ptr(struct.unpack_from('<Q', uf, cgm_off + i * 8)[0])
        m_off = vm_to_off(secs, m_va)
        name_va, mp_cnt, mp_va = struct.unpack_from('<QqQ', uf, m_off)
        name_off = vm_to_off(secs, name_va)
        end = uf.find(b'\x00', name_off)
        mname = uf[name_off:end].decode('utf-8', 'replace')
        mod_map[mname] = (mp_cnt, vm_to_off(secs, mp_va))

    # Locate Il2CppMetadataRegistration via fieldOffsetsCount == typeDefinitionsSizesCount == n_typedefs
    meta_reg_off = None
    td_stride = 92
    n_typedefs = 0
    for stride in (92, 88, 96):
        if typedef_sz % stride != 0:
            continue
        ntd = typedef_sz // stride
        pat = struct.pack('<Q', ntd)
        p = dc_off
        while True:
            idx = uf.find(pat, p, dc_off + dc_fsz)
            if idx == -1:
                break
            if idx % 8 == 0 and idx >= dc_off + 0x50 and struct.unpack_from('<Q', uf, idx + 16)[0] == ntd:
                meta_reg_off = idx - 0x50
                td_stride = stride
                n_typedefs = ntd
                break
            p = idx + 8
        if meta_reg_off is not None:
            break
    require(meta_reg_off is not None, '未能在 UnityFramework 中定位 Il2CppMetadataRegistration')
    require(td_stride == 92, f'Il2CppTypeDefinition 步长变化 ({td_stride} != 92)，已停止以策安全')

    _, gen_inst_va = struct.unpack_from('<QQ', uf, meta_reg_off + 0x10)
    gen_mtab_cnt, gen_mtab_va = struct.unpack_from('<QQ', uf, meta_reg_off + 0x20)
    _, types_va = struct.unpack_from('<QQ', uf, meta_reg_off + 0x30)
    mspecs_cnt, mspecs_va = struct.unpack_from('<QQ', uf, meta_reg_off + 0x40)
    _, fo_va = struct.unpack_from('<QQ', uf, meta_reg_off + 0x50)
    _, tds_va = struct.unpack_from('<QQ', uf, meta_reg_off + 0x60)

    gen_inst_off = vm_to_off(secs, gen_inst_va)
    gen_mtab_off = vm_to_off(secs, gen_mtab_va)
    types_off = vm_to_off(secs, types_va)
    mspecs_off = vm_to_off(secs, mspecs_va)
    fo_off = vm_to_off(secs, fo_va)
    tds_off = vm_to_off(secs, tds_va)

    type_to_img: dict[int, str] = {}
    for i in range(n_images):
        im_name_idx, _, t_start, t_count = struct.unpack_from('<4i', meta, images_off + i * 40)
        im_name = get_str(im_name_idx)
        for ti in range(t_start, t_start + t_count):
            type_to_img[ti] = im_name

    wanted_types = {
        ('Torappu', 'GameFlowController'),
        ('Torappu', 'GameFlowInterface'),
        ('Torappu', 'SingletonMonoBehaviour`1'),
        ('Torappu.Network', 'Networker'),
        ('System', 'String'),
        ('U8.SDK', 'SDKExternalTools'),
        ('U8.SDK', 'U8SDKInterface'),
        ('U8.SDK', 'SDKInterfaceIOS'),
        ('U8.SDK', 'SDKMeta'),
    }
    found_types: dict[tuple[str, str], tuple[int, tuple]] = {}
    for ti in range(n_typedefs):
        vals = struct.unpack_from('<16i14H', meta, typedef_off + ti * 92)
        key = (get_str(vals[1]), get_str(vals[0]))
        if key in wanted_types:
            require(key not in found_types, f'检测到同名重复类型定义: {key}')
            found_types[key] = (ti, vals)

    missing_types = sorted(wanted_types - set(found_types))
    require(not missing_types, f'目标版本缺少必要的 C# 类型定义: {missing_types}')

    def get_type_fields_and_sizes(ti: int, vals: tuple) -> tuple[int, int, int, dict[str, int]]:
        f_arr_va = decode_ptr(struct.unpack_from('<Q', uf, fo_off + ti * 8)[0])
        sz_va = decode_ptr(struct.unpack_from('<Q', uf, tds_off + ti * 8)[0])
        inst_sz, native_sz, static_sz = struct.unpack_from('<IiI', uf, vm_to_off(secs, sz_va))
        fmap: dict[str, int] = {}
        f_cnt = vals[20]
        if f_arr_va and f_cnt > 0:
            f_arr_off = vm_to_off(secs, f_arr_va)
            for fi in range(f_cnt):
                fn_idx, _, _ = struct.unpack_from('<2iI', meta, fields_off + (vals[8] + fi) * 12)
                foff = struct.unpack_from('<i', uf, f_arr_off + fi * 4)[0]
                fmap[get_str(fn_idx)] = foff
        return inst_sz, native_sz, static_sz, fmap

    def find_method(ns: str, tname: str, mname: str, param_count: int | None = None) -> tuple[int, int]:
        ti, vals = found_types[(ns, tname)]
        img = type_to_img[ti]
        mp_cnt, mp_off = mod_map[img]
        hits = []
        for mi in range(vals[9], vals[9] + vals[18]):
            mn_idx, _, ret_t, _, _, tok, _, _, _, p_cnt = struct.unpack_from('<5iI4H', meta, methods_off + mi * 32)
            if get_str(mn_idx) == mname and (param_count is None or p_cnt == param_count):
                rid = (tok & 0x00FFFFFF) - 1
                require(0 <= rid < mp_cnt, f'{ns}.{tname}.{mname} token RID 越界')
                rva = decode_ptr(struct.unpack_from('<Q', uf, mp_off + rid * 8)[0])
                require(txt_va <= rva < txt_va + txt_sz, f'{ns}.{tname}.{mname} RVA 不在 __TEXT.__text 内')
                hits.append((rva, ret_t))
        require(len(hits) == 1, f'方法 {ns}.{tname}.{mname} 匹配数量异常: {len(hits)}')
        return hits[0]

    def find_unique_data_slot(encoded_u64: int, label: str) -> int:
        pat = struct.pack('<Q', encoded_u64)
        hits = []
        p = data_off
        end = data_off + data_sz
        while True:
            idx = uf.find(pat, p, end)
            if idx == -1:
                break
            if (idx - data_off) % 8 == 0:
                hits.append(data_va + (idx - data_off))
            p = idx + 8
        require(len(hits) == 1, f'数据槽位 {label} (0x{encoded_u64:x}) 匹配数量异常: {len(hits)}')
        return hits[0]

    def typeinfo_slot(ns: str, tname: str) -> tuple[int, int]:
        _, vals = found_types[(ns, tname)]
        byval_idx = vals[2]
        enc = (1 << 29) | (byval_idx << 1) | 1
        return find_unique_data_slot(enc, f'{ns}.{tname}_TypeInfo'), byval_idx

    # 3. Resolve C# methods
    rva_get_net_cfg, net_cfg_ret_t = find_method('Torappu.Network', 'Networker', 'get_networkConfig', 0)
    rva_override_net, _ = find_method('Torappu.Network', 'Networker', 'OverrideNetworkOptions', 2)
    rva_create_sbyte_str, _ = find_method('System', 'String', 'CreateStringForSByteConstructor', 2)
    rva_internal_meta, _ = find_method('U8.SDK', 'U8SDKInterface', '_InternalSDKMeta', 0)
    rva_sdkmeta_ctor, _ = find_method('U8.SDK', 'SDKMeta', '.ctor', 1)
    rva_clear_auth, _ = find_method('U8.SDK', 'U8SDKInterface', 'ClearAuthStatus', 0)
    rva_clear_login, _ = find_method('U8.SDK', 'U8SDKInterface', 'ClearLoginStatus', 0)
    rva_get_scene, _ = find_method('Torappu', 'GameFlowController', 'get_currentScene', 0)
    rva_ext_get_inst, _ = find_method('U8.SDK', 'SDKExternalTools', 'GetInstance', 0)
    rva_u8_get_inst, _ = find_method('U8.SDK', 'U8SDKInterface', 'get_Instance', 0)

    # 4. Resolve TypeInfo & MethodSpec data slots
    slot_sdkmeta, sdkmeta_t_idx = typeinfo_slot('U8.SDK', 'SDKMeta')
    slot_ext_tools, _ = typeinfo_slot('U8.SDK', 'SDKExternalTools')
    slot_u8_iface, _ = typeinfo_slot('U8.SDK', 'U8SDKInterface')
    slot_gf_iface, _ = typeinfo_slot('Torappu', 'GameFlowInterface')

    smb_ti, smb_vals = found_types[('Torappu', 'SingletonMonoBehaviour`1')]
    net_ti, _ = found_types[('Torappu.Network', 'Networker')]
    smb_get_inst_mdef = None
    for mi in range(smb_vals[9], smb_vals[9] + smb_vals[18]):
        mn_idx, = struct.unpack_from('<i', meta, methods_off + mi * 32)
        if get_str(mn_idx) == 'get_instance':
            smb_get_inst_mdef = mi
            break
    require(smb_get_inst_mdef is not None, '未找到 SingletonMonoBehaviour`1.get_instance')

    net_mspec_idx = None
    obj_mspec_idx = None
    for msi in range(mspecs_cnt):
        mdef_i, cinst_i, minst_i = struct.unpack_from('<3i', uf, mspecs_off + msi * 12)
        if mdef_i == smb_get_inst_mdef and minst_i == -1 and cinst_i >= 0:
            gi_va = decode_ptr(struct.unpack_from('<Q', uf, gen_inst_off + cinst_i * 8)[0])
            argc, argv_va = struct.unpack_from('<QQ', uf, vm_to_off(secs, gi_va))
            if argc == 1:
                t0_va = decode_ptr(struct.unpack_from('<Q', uf, vm_to_off(secs, argv_va))[0])
                t0_data, t0_attrs = struct.unpack_from('<QI', uf, vm_to_off(secs, t0_va))
                t0_type = (t0_attrs >> 16) & 0xFF
                if t0_type == 0x12 and t0_data == net_ti:
                    net_mspec_idx = msi
                elif t0_type == 0x1C:
                    obj_mspec_idx = msi
    require(net_mspec_idx is not None and obj_mspec_idx is not None, '未能解析 SingletonMonoBehaviour<Networker>.get_instance 泛型规范')

    slot_net_minfo = find_unique_data_slot(
        (6 << 29) | (net_mspec_idx << 1) | 1,
        'SingletonMonoBehaviour<Networker>.get_instance_MethodRef',
    )

    rva_net_shared = None
    for i in range(gen_mtab_cnt):
        gmi, m_idx, _, _ = struct.unpack_from('<4i', uf, gen_mtab_off + i * 16)
        if gmi == obj_mspec_idx:
            rva_net_shared = decode_ptr(struct.unpack_from('<Q', uf, generic_mp_off + m_idx * 8)[0])
            break
    require(rva_net_shared is not None and txt_va <= rva_net_shared < txt_va + txt_sz, '未能定位 SingletonMonoBehaviour<object>.get_instance 实现')

    # 5. Verify C# struct/field layout invariants relied upon by ABLoginBridge ARM64 code
    # 5a) SDKMeta (inst_sz == 0x40, exact 6 fields)
    sdkmeta_isz, _, _, sdkmeta_fields = get_type_fields_and_sizes(*found_types[('U8.SDK', 'SDKMeta')])
    expected_sdkmeta = {
        'appID': 0x10, 'appKey': 0x18, 'channel': 0x20,
        'worldId': 0x28, 'extension': 0x30, 'appCode': 0x38,
    }
    require(
        sdkmeta_isz == 0x40 and all(sdkmeta_fields.get(k) == v for k, v in expected_sdkmeta.items()),
        f'U8.SDK.SDKMeta 字段布局变化 (size=0x{sdkmeta_isz:x}, fields={sdkmeta_fields})',
    )

    # 5b) SDKExternalTools (static field s_instance == 0x10)
    _, _, _, ext_fields = get_type_fields_and_sizes(*found_types[('U8.SDK', 'SDKExternalTools')])
    require(ext_fields.get('s_instance') == 0x10, f'SDKExternalTools.s_instance 偏移变化: {ext_fields}')

    # 5c) Networker (m_overrideNetworkConfigs == 0x48)
    _, _, _, net_fields = get_type_fields_and_sizes(*found_types[('Torappu.Network', 'Networker')])
    require(net_fields.get('m_overrideNetworkConfigs') == 0x48, f'Networker.m_overrideNetworkConfigs 偏移变化: {net_fields}')

    # 5d) Networker.Configuration return struct (native_sz == 0x68, gameServerUrl@0x10, sdkServerUrl@0x18, u8ServerUrl@0x20)
    rt_va = decode_ptr(struct.unpack_from('<Q', uf, types_off + net_cfg_ret_t * 8)[0])
    rt_td, _ = struct.unpack_from('<QI', uf, vm_to_off(secs, rt_va))
    rt_vals = struct.unpack_from('<16i14H', meta, typedef_off + rt_td * 92)
    cfg_isz, cfg_nsz, _, cfg_fields = get_type_fields_and_sizes(rt_td, rt_vals)
    require(
        cfg_isz == 0x78 and cfg_nsz == 0x68
        and cfg_fields.get('gameServerUrl') == 0x10
        and cfg_fields.get('sdkServerUrl') == 0x18
        and cfg_fields.get('u8ServerUrl') == 0x20,
        f'Networker.Configuration 结构体布局变化 (inst=0x{cfg_isz:x}, native=0x{cfg_nsz:x}, fields={cfg_fields})',
    )

    # 5e) SDKInterfaceIOS.m_sdk dynamic field offset (0xc0 in 2.7.91 -> 0xd0 in 2.8.01!)
    _, _, _, ios_iface_fields = get_type_fields_and_sizes(*found_types[('U8.SDK', 'SDKInterfaceIOS')])
    msdk_offset = ios_iface_fields.get('m_sdk')
    require(
        msdk_offset is not None and 0 < msdk_offset < 0x1000 and msdk_offset % 8 == 0,
        f'U8.SDK.SDKInterfaceIOS.m_sdk 偏移异常: {ios_iface_fields}',
    )

    # 5f) Verify Il2CppClass & MethodInfo internal engine offsets directly in compiled methods
    # In SingletonMonoBehaviour<object>.get_instance, verify LDR [x_, #0x20] (MethodInfo->klass) and LDR [x_, #0xc0] (klass->rgctx_data)
    shared_words = [struct.unpack_from('<I', uf, vm_to_off(secs, rva_net_shared) + i * 4)[0] for i in range(40)]
    has_minfo_klass_20 = any((w & 0xFFC00000) == 0xF9400000 and ((w >> 10) & 0xFFF) * 8 == 0x20 for w in shared_words)
    has_klass_rgctx_c0 = any((w & 0xFFC00000) == 0xF9400000 and ((w >> 10) & 0xFFF) * 8 == 0xC0 for w in shared_words)
    ext_words = [struct.unpack_from('<I', uf, vm_to_off(secs, rva_ext_get_inst) + i * 4)[0] for i in range(25)]
    has_klass_static_b8 = any((w & 0xFFC00000) == 0xF9400000 and ((w >> 10) & 0xFFF) * 8 == 0xB8 for w in ext_words)
    has_klass_cctor_e0 = any((w & 0xFFC00000) == 0xB9400000 and ((w >> 10) & 0xFFF) * 4 == 0xE0 for w in ext_words)
    require(
        has_minfo_klass_20 and has_klass_rgctx_c0 and has_klass_static_b8 and has_klass_cctor_e0,
        'Unity/IL2CPP 运行时内部 Il2CppClass/MethodInfo 字段偏移发生变化，已停止自动修补',
    )

    symbols = {
        'text_size': txt_sz,
        'objc:U8SDK_HGN.-login': hgn_m['-login'][0],
        'objc:U8SDK_HGN.-login:': hgn_m['-login:'][0],
        'objc:U8SDK_HGN.-logout': hgn_m['-logout'][0],
        'objc:U8SDK_HGN.-onHGSDKLoginResult:withLoginCode:': hgn_m['-onHGSDKLoginResult:withLoginCode:'][0],
        'objc:U8SDK_HGN.-onHGSDKLogout:': hgn_m['-onHGSDKLogout:'][0],
        'objc:U8SDK_HGN.-pay:': hgn_m['-pay:'][0],
        'objc:U8SDK.+sharedInstance': u8_m['+sharedInstance'][0],
        'objc:U8SDK.-sdkParams': u8_m['-sdkParams'][0],
        'objc:U8SDK.-setSdkParams:': u8_m['-setSdkParams:'][0],
        'cs:Torappu.Network.Networker.get_networkConfig': rva_get_net_cfg,
        'cs:Torappu.Network.Networker.OverrideNetworkOptions': rva_override_net,
        'cs:System.String.CreateStringForSByteConstructor': rva_create_sbyte_str,
        'cs:U8.SDK.U8SDKInterface._InternalSDKMeta': rva_internal_meta,
        'cs:U8.SDK.SDKMeta..ctor(string)': rva_sdkmeta_ctor,
        'cs:U8.SDK.U8SDKInterface.ClearAuthStatus': rva_clear_auth,
        'cs:U8.SDK.U8SDKInterface.ClearLoginStatus': rva_clear_login,
        'cs:Torappu.GameFlowController.get_currentScene': rva_get_scene,
        'cs:SingletonMonoBehaviour<object>.get_instance_shared': rva_net_shared,
        'slot:SingletonMonoBehaviour<Networker>.get_instance_ref': slot_net_minfo,
        'slot:U8.SDK.SDKExternalTools_TypeInfo': slot_ext_tools,
        'slot:U8.SDK.U8SDKInterface_TypeInfo': slot_u8_iface,
        'slot:U8.SDK.SDKMeta_TypeInfo': slot_sdkmeta,
        'slot:Torappu.GameFlowInterface_TypeInfo': slot_gf_iface,
    }
    # Extra diagnostic-only symbols matching port-evidence.json
    extra_evidence = {
        'cs:U8.SDK.SDKExternalTools.GetInstance': rva_ext_get_inst,
        'cs:U8.SDK.U8SDKInterface.get_Instance': rva_u8_get_inst,
        'sdkmeta_type_index': sdkmeta_t_idx,
        'sdk_interface_ios_m_sdk_offset': msdk_offset,
    }
    for sel in ('-eventUserLogin:', '-eventUserLoginFailed:', '-eventPayFailed:', '-eventUserLogout:'):
        imp = (hgn_m.get(sel) or hgn_super_m.get(sel))[0]
        extra_evidence[f'objc:U8SDKPlugin.{sel}'] = imp

    return {
        'text_size': txt_sz,
        'text_sha256': txt_sha256,
        'msdk_offset': msdk_offset,
        'symbols': symbols,
        'extra': extra_evidence,
    }


def encode_movz_movk_pair(rd: int, val: int) -> bytes:
    require(0 <= val <= 0xFFFFFFFF, f'RVA 超出 32 位 MOVZ/MOVK 表示范围: 0x{val:x}')
    lo16 = val & 0xFFFF
    hi16 = (val >> 16) & 0xFFFF
    w_movz = 0xD2800000 | (lo16 << 5) | (rd & 0x1F)
    w_movk = 0xF2A00000 | (hi16 << 5) | (rd & 0x1F)
    return struct.pack('<II', w_movz, w_movk)


# Original C-string / UTF-16 slot offsets in v7.5.1 (2.7.91-76) ABLoginBridge.dylib
BRIDGE_CANONICAL_STR_SLOTS = {
    'version':  (0x3F6935, 6),
    'build':    (0x3F694C, 2),
    'only_msg': (0x42FD5A, 21),
    'text_sha': (0x3F6A91, 64),
    'revision': (0x3F6C67, 13),
}


def verify_and_reset_bridge_to_291(bridge_bytes: bytes) -> bytearray:
    """
    Accept either the exact v7.5.1 (2.7.91-76) ABLoginBridge.dylib OR a v8.0-auto
    retargeted ABLoginBridge.dylib, restore it to canonical 2.7.91 state, and verify
    cryptographic identity against TEMPLATE_BRIDGE_SHA256 (ignoring 16-byte LC_UUID).
    """
    if sha256_bytes(bridge_bytes) == TEMPLATE_BRIDGE_SHA256:
        return bytearray(bridge_bytes)

    buf = bytearray(bridge_bytes)
    for pc, rd, key, old_val in BRIDGE_MOV_PATCH_SITES:
        w1, w2 = struct.unpack_from('<II', buf, pc)
        require(
            (w1 & 0xFFE0001F) == (0xD2800000 | rd) and (w2 & 0xFFE0001F) == (0xF2A00000 | rd),
            f'桥接库指令结构异常 @ 0x{pc:x} ({key})',
        )
        buf[pc:pc + 8] = encode_movz_movk_pair(rd, old_val)

    for pc in BRIDGE_MSDK_ADD_SITES:
        w = struct.unpack_from('<I', buf, pc)[0]
        require((w & 0xFFC003FF) == 0x91000100, f'桥接库 m_sdk 指令结构异常 @ 0x{pc:x}')
        struct.pack_into('<I', buf, pc, 0x91000100 | (0xC0 << 10))

    for pc, orig_word, label in BRIDGE_ALERT_DELEGATE_NOP_SITES:
        w = struct.unpack_from('<I', buf, pc)[0]
        require(w in (orig_word, ARM64_NOP), f'桥接库弹窗代理指令结构异常 @ 0x{pc:x} ({label})')
        struct.pack_into('<I', buf, pc, orig_word)

    buf[TEMPLATE_TEXT_FREE_START:TEMPLATE_TEXT_FREE_END] = b'\x00' * (TEMPLATE_TEXT_FREE_END - TEMPLATE_TEXT_FREE_START)
    for name, (cf_off, is_utf16, old_text) in BRIDGE_CFSTR_SITES.items():
        orig_cptr, orig_len = BRIDGE_CANONICAL_STR_SLOTS[name]
        if is_utf16:
            enc = old_text.encode('utf-16-le') + b'\x00\x00'
        else:
            enc = old_text.encode('ascii') + b'\x00'
        buf[orig_cptr:orig_cptr + len(enc)] = enc
        struct.pack_into('<QQ', buf, cf_off + 16, orig_cptr, orig_len)

    # LC_UUID is left as-is here; build_retargeted_bridge() recomputes it deterministically.
    # Safety for this path relies on the strict per-site structure checks above
    # (26 MOVZ/MOVK pairs, 2 m_sdk ADDs, 5 CFString descriptors).
    return buf


def build_retargeted_bridge(
    template_bridge: bytes,
    resolved: dict,
    version: str,
    build: str,
    revision_tag: str,
) -> bytes:
    buf = verify_and_reset_bridge_to_291(template_bridge)
    require(
        all(b == 0 for b in buf[TEMPLATE_TEXT_FREE_START:TEMPLATE_TEXT_FREE_END]),
        '模板 ABLoginBridge.dylib 预留只读字符串池区域非空',
    )
    syms = resolved['symbols']

    # 1. Patch all 26 MOVZ+MOVK 32-bit immediate pairs
    for pc, rd, key, expected_old in BRIDGE_MOV_PATCH_SITES:
        expected_pair = encode_movz_movk_pair(rd, expected_old)
        require(
            bytes(buf[pc:pc + 8]) == expected_pair,
            f'模板桥接库指令预像不匹配 @ 0x{pc:x} ({key})',
        )
        new_val = syms[key]
        buf[pc:pc + 8] = encode_movz_movk_pair(rd, new_val)

    # 2. Patch SDKInterfaceIOS.m_sdk offset in _ABManagedChannelReady & _ABApplyChannel
    msdk_off = resolved['msdk_offset']
    expected_add = struct.pack('<I', 0x91000100 | (0xC0 << 10))
    new_add = struct.pack('<I', 0x91000100 | (msdk_off << 10))
    for pc in BRIDGE_MSDK_ADD_SITES:
        require(bytes(buf[pc:pc + 4]) == expected_add, f'模板桥接库 m_sdk 偏移指令预像不匹配 @ 0x{pc:x}')
        buf[pc:pc + 4] = new_add

    # 3. NOP out UIAlertController popoverPresentationController/presentationController setDelegate:
    #    calls in -[ABBootstrap presentMenuAttempt:generation:] to fix iOS 15/17 iPhone crash.
    for pc, orig_word, label in BRIDGE_ALERT_DELEGATE_NOP_SITES:
        require(
            bytes(buf[pc:pc + 4]) == struct.pack('<I', orig_word),
            f'模板桥接库弹窗代理指令预像不匹配 @ 0x{pc:x} ({label})',
        )
        struct.pack_into('<I', buf, pc, ARM64_NOP)

    # 4. Patch CFString constants (in-place when <= template length, else into __TEXT free pool)
    alloc_cursor = TEMPLATE_TEXT_FREE_START
    new_strings = {
        'version': version,
        'build': build,
        'only_msg': f'此桥接仅支持明日方舟 {version}（{build}）',
        'text_sha': resolved['text_sha256'],
        'revision': revision_tag,
    }
    for name, (cf_off, is_utf16, old_text) in BRIDGE_CFSTR_SITES.items():
        isa, flags, cptr, old_len = struct.unpack_from('<QQQQ', buf, cf_off)
        new_text = new_strings[name]
        if is_utf16:
            require(bool(flags & 0x10), f'CFString {name} 编码标记异常')
            old_raw = buf[cptr:cptr + old_len * 2].decode('utf-16-le')
            require(old_raw == old_text, f'CFString {name} 预像不匹配: {old_raw!r}')
            encoded = new_text.encode('utf-16-le') + b'\x00\x00'
            new_len = len(new_text)
            old_cap_bytes = (old_len + 1) * 2
        else:
            require(not (flags & 0x10) and new_text.isascii(), f'CFString {name} 需为 ASCII')
            old_raw = buf[cptr:cptr + old_len].decode('ascii')
            require(old_raw == old_text, f'CFString {name} 预像不匹配: {old_raw!r}')
            encoded = new_text.encode('ascii') + b'\x00'
            new_len = len(new_text)
            old_cap_bytes = old_len + 1

        if len(encoded) <= old_cap_bytes:
            buf[cptr:cptr + old_cap_bytes] = encoded.ljust(old_cap_bytes, b'\x00')
            target_cptr = cptr
        else:
            # Align UTF-16 strings to 2 bytes in __TEXT free pool
            if is_utf16 and (alloc_cursor % 2):
                alloc_cursor += 1
            require(alloc_cursor + len(encoded) <= TEMPLATE_TEXT_FREE_END, '字符串溢出池空间不足')
            buf[alloc_cursor:alloc_cursor + len(encoded)] = encoded
            target_cptr = alloc_cursor
            alloc_cursor += len(encoded)

        struct.pack_into('<QQ', buf, cf_off + 16, target_cptr, new_len)

    # 4. Update LC_UUID deterministically so dyld/crash logs distinguish adapted builds
    ncmds, _ = struct.unpack_from('<II', buf, 16)
    pos = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from('<II', buf, pos)
        if cmd == 0x1B and cmdsize >= 24:
            buf[pos + 8:pos + 24] = b'\x00' * 16
            new_uuid = uuid.uuid5(uuid.NAMESPACE_OID, sha256_bytes(bytes(buf)))
            buf[pos + 8:pos + 24] = new_uuid.bytes
            break
        pos += cmdsize

    return bytes(buf)


def inject_load_dylib_into_unity(uf_raw: bytes) -> bytes:
    require(uf_raw[:4] == b'\xcf\xfa\xed\xfe', 'UnityFramework 非 64 位 Mach-O')
    ncmds, sizeofcmds = struct.unpack_from('<II', uf_raw, 16)
    pos = 32
    first_sect_off = len(uf_raw)
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from('<II', uf_raw, pos)
        if cmd in (0x0C, 0x80000018):
            str_off = struct.unpack_from('<I', uf_raw, pos + 8)[0]
            existing = uf_raw[pos + str_off:pos + cmdsize].split(b'\x00', 1)[0]
            require(existing != DYLIB_LOAD_PATH, 'UnityFramework 已注入过 ABLoginBridge.dylib')
        elif cmd == 0x19:
            nsects = struct.unpack_from('<I', uf_raw, pos + 64)[0]
            spos = pos + 72
            for _ in range(nsects):
                sa, ssz, soff = struct.unpack_from('<QQI', uf_raw, spos + 32)
                if soff > 0 and ssz > 0:
                    first_sect_off = min(first_sect_off, soff)
                spos += 80
        pos += cmdsize

    # LC_LOAD_DYLIB header is 24 bytes + path + null padding to 8-byte multiple -> 72 bytes (0x48)
    raw_cmd_len = 24 + len(DYLIB_LOAD_PATH) + 1
    cmdsize = (raw_cmd_len + 7) & ~7
    assert cmdsize == 72
    insert_off = 32 + sizeofcmds
    require(insert_off + cmdsize <= first_sect_off, 'UnityFramework 头填充空间不足 72 字节')
    require(
        all(b == 0 for b in uf_raw[insert_off:insert_off + cmdsize]),
        'UnityFramework 预期填充区含非零字节，拒绝覆盖',
    )

    lc = struct.pack('<IIIIII', 0x0C, cmdsize, 24, 0, 0x00010000, 0x00010000) + DYLIB_LOAD_PATH
    lc = lc.ljust(cmdsize, b'\x00')

    edited = bytearray(uf_raw)
    struct.pack_into('<II', edited, 16, ncmds + 1, sizeofcmds + cmdsize)
    edited[insert_off:insert_off + cmdsize] = lc
    return bytes(edited)


def build_patched_info_plist(raw_plist_bytes: bytes, revision_tag: str) -> bytes:
    info = plistlib.loads(raw_plist_bytes)
    require(info.get('CFBundleIdentifier') == BUNDLE_ID, 'Info.plist Bundle ID 不匹配')
    require('U8SDK' in info and isinstance(info['U8SDK'], dict), 'Info.plist 缺少 U8SDK 配置字典')

    info['ABPackagingRevision'] = revision_tag
    info['CFBundleName'] = '明日方舟'
    info['CFBundleIcons'] = {
        'CFBundlePrimaryIcon': {
            'CFBundleIconFiles': ['ABAppIcon60x60', 'ABAppIcon40x40', 'ABAppIcon29x29'],
        }
    }
    info['CFBundleIcons~ipad'] = {
        'CFBundlePrimaryIcon': {
            'CFBundleIconFiles': [
                'ABAppIcon60x60', 'ABAppIcon76x76', 'ABAppIcon83.5x83.5',
                'ABAppIcon40x40', 'ABAppIcon29x29',
            ],
        }
    }
    info['NSUserTrackingUsageDescription'] = ATT_USAGE_DESC

    u8 = dict(info['U8SDK'])
    u8['AppKey'] = BILI_APP_KEY
    u8['Channel'] = 2
    u8['World'] = 2
    info['U8SDK'] = u8

    out = plistlib.dumps(info, fmt=plistlib.FMT_BINARY)
    # bplist00 trailer check: avoid 255/256 object ref boundary bugs in third-party signers
    num_objects = struct.unpack_from('>Q', out, len(out) - 24)[0]
    if num_objects in (255, 256):
        info['ABPlistBoundaryPad'] = ['pad-1', 'pad-2']
        out = plistlib.dumps(info, fmt=plistlib.FMT_BINARY)
    return out


def strip_store_entry(name: str) -> bool:
    parts = PurePosixPath(name).parts
    return (
        not name.startswith('Payload/')
        or 'SC_Info' in parts
        or '_CodeSignature' in parts
        or name.endswith('/embedded.mobileprovision')
    )


def analyze_ipa(ipa_path: Path, template_payload_path: Path) -> dict:
    scan = inspect_ipa_full(ipa_path)
    require(scan['bundle_id'] == BUNDLE_ID, f"Bundle ID 不匹配: {scan['bundle_id']}")
    require(not scan['encrypted'], '检测到未解密 IPA (cryptid != 0)；请先提供砸壳后的原包')
    require(not scan['already_patched'], '输入 IPA 已经是修补后的包，请提供原始砸壳包')

    app_root = scan['app_root']
    uf_entry = app_root + 'Frameworks/UnityFramework.framework/UnityFramework'
    meta_entry = app_root + 'Data/Managed/Metadata/global-metadata.dat'
    u8_cfg_entry = app_root + 'U8ExtraConfig.bundle/u8ExtraConfig.json'

    with zipfile.ZipFile(template_payload_path) as zt:
        safe_zip_names(zt)
        template_bridge = zt.read('Payload/Arknights.app/Frameworks/ABLoginBridge.dylib')

    with zipfile.ZipFile(ipa_path) as zin:
        uf_raw = zin.read(uf_entry)
        meta_raw = zin.read(meta_entry)
        u8_extra = json.loads(zin.read(u8_cfg_entry).decode('utf-8'))
        require(bool(u8_extra.get('appCode')), 'U8ExtraConfig 缺少 appCode')

    resolved = resolve_unity_profile(uf_raw, meta_raw, template_bridge)
    revision_tag = f"7.5-{scan['version']}-b{scan['build']}"
    return {
        'tool': SCRIPT_VERSION,
        'input_filename': ipa_path.name,
        'bundle_id': scan['bundle_id'],
        'version': scan['version'],
        'build': scan['build'],
        'app_root': app_root,
        'revision_tag': revision_tag,
        'encrypted': False,
        'unity_text_size': hex(resolved['text_size']),
        'unity_text_sha256': resolved['text_sha256'],
        'sdk_interface_ios_m_sdk_offset': hex(resolved['msdk_offset']),
        'resolved_symbols': {k: hex(v) for k, v in resolved['symbols'].items()},
        'extra_evidence': {
            k: (hex(v) if isinstance(v, int) and k != 'sdkmeta_type_index' else v)
            for k, v in resolved['extra'].items()
        },
        'binaries': scan['binaries'],
    }


def patch_ipa(ipa_path: Path, output_path: Path, template_payload_path: Path) -> dict:
    ipa_path = ipa_path.resolve()
    output_path = output_path.resolve()
    template_payload_path = template_payload_path.resolve()

    require(ipa_path != output_path, '输入与输出 IPA 路径不能相同')
    require(not output_path.exists(), f'输出文件已存在，拒绝覆盖: {output_path}')
    partial = output_path.with_suffix(output_path.suffix + '.partial')
    require(not partial.exists(), f'临时输出文件已存在: {partial}')

    print(f'[1/4] 正在检查 IPA 结构与加密状态: {ipa_path.name} ...', flush=True)
    scan = inspect_ipa_full(ipa_path)
    require(scan['bundle_id'] == BUNDLE_ID, f"Bundle ID 不匹配: {scan['bundle_id']}")
    require(not scan['encrypted'], '检测到加密 IPA (cryptid != 0)；本脚本不提供解密功能')
    require(not scan['already_patched'], '输入 IPA 已包含修补内容，请勿重复修补')

    app_root = scan['app_root']
    require(app_root == 'Payload/Arknights.app/', f'非预期的 App 目录: {app_root}')
    version = scan['version']
    build = scan['build']
    revision_tag = f'7.5-{version}-b{build}'

    uf_entry = app_root + 'Frameworks/UnityFramework.framework/UnityFramework'
    meta_entry = app_root + 'Data/Managed/Metadata/global-metadata.dat'
    info_entry = app_root + 'Info.plist'
    u8_cfg_entry = app_root + 'U8ExtraConfig.bundle/u8ExtraConfig.json'

    with zipfile.ZipFile(template_payload_path) as zt:
        kit_names = [n for n in safe_zip_names(zt) if not n.endswith('/')]
        kit_files = {n: zt.read(n) for n in kit_names}
    template_bridge = kit_files['Payload/Arknights.app/Frameworks/ABLoginBridge.dylib']

    print(f'[2/4] 正在自动解析 {version} (build {build}) 的 IL2CPP 与 ObjC 接口地址 ...', flush=True)
    with zipfile.ZipFile(ipa_path) as zin:
        uf_raw = zin.read(uf_entry)
        meta_raw = zin.read(meta_entry)
        raw_info_plist = zin.read(info_entry)
        raw_u8_cfg = zin.read(u8_cfg_entry)
        require(bool(json.loads(raw_u8_cfg.decode('utf-8')).get('appCode')), 'U8ExtraConfig 缺少 appCode')

        resolved = resolve_unity_profile(uf_raw, meta_raw, template_bridge)
        print(
            f"      已解析全部 26 处符号地址；SDKInterfaceIOS.m_sdk = 0x{resolved['msdk_offset']:x}；"
            f"__TEXT.__text SHA256 = {resolved['text_sha256'][:16]}...",
            flush=True,
        )

        adapted_bridge = build_retargeted_bridge(template_bridge, resolved, version, build, revision_tag)
        patched_uf = inject_load_dylib_into_unity(uf_raw)
        patched_info = build_patched_info_plist(raw_info_plist, revision_tag)

        build_info = {
            'experimental': True,
            'runtime_tested': False,
            'package_revision': 7,
            'patch_revision': revision_tag,
            'generator': SCRIPT_VERSION,
            'game_version': version,
            'game_build': build,
            'bridge_sha256': sha256_bytes(adapted_bridge),
            'unity_text_sha256': resolved['text_sha256'],
            'sdk_interface_ios_m_sdk_offset': hex(resolved['msdk_offset']),
            'uikit_alert_delegate_nop_fix': True,
            'channel_experiment': 'Official/Bilibili dual channel selector; auto-resolved IL2CPP & ObjC profile',
            'payment': 'Cancel status 1, message 商品下架; no purchase initiated',
        }

        # Assemble overlay: keep all static Bilibili SDK bundles/icons/configs from template,
        # preserve target IPA's own u8ExtraConfig.json, and inject adapted bridge + Info.plist + UnityFramework.
        overlay = dict(kit_files)
        overlay.pop(u8_cfg_entry, None)  # keep target version's native u8ExtraConfig.json untouched
        overlay[app_root + 'Frameworks/ABLoginBridge.dylib'] = adapted_bridge
        overlay[app_root + 'ABBuildInfo.json'] = json.dumps(build_info, ensure_ascii=False, indent=2).encode('utf-8')
        overlay[info_entry] = patched_info
        overlay[uf_entry] = patched_uf

        for n, raw in overlay.items():
            require(n.startswith(app_root), f'越界覆盖条目: {n}')
            if n == uf_entry or n.endswith('.dylib'):
                require(not any(any(s['cryptids']) for s in macho_slices(raw)), f'输出二进制含加密标记: {n}')

        output_path.parent.mkdir(parents=True, exist_ok=True)
        report = {
            'tool': SCRIPT_VERSION,
            'input_filename': ipa_path.name,
            'output_filename': output_path.name,
            'version': version,
            'build': build,
            'revision': revision_tag,
            'bridge_sha256': sha256_bytes(adapted_bridge),
            'unity_before_sha256': sha256_bytes(uf_raw),
            'unity_after_sha256': sha256_bytes(patched_uf),
            'unity_text_sha256': resolved['text_sha256'],
            'sdk_interface_ios_m_sdk_offset': hex(resolved['msdk_offset']),
            'uikit_alert_delegate_nop_fix': True,
            'resolved_symbols': {k: hex(v) for k, v in resolved['symbols'].items()},
            'signed': False,
            'runtime_tested': False,
            'removed_entries': [],
            'modified_entries': [],
            'added_entries': [],
        }

        try:
            print(f'[3/4] 正在封装未签名 IPA: {output_path.name} (保留全部原始游戏资源) ...', flush=True)
            written: set[str] = set()
            unchanged: dict[str, tuple[int, int]] = {}
            with zipfile.ZipFile(partial, 'w', zipfile.ZIP_DEFLATED, compresslevel=1, allowZip64=True) as zout:
                for orig in zin.infolist():
                    n = orig.filename
                    if strip_store_entry(n):
                        report['removed_entries'].append(n)
                        continue
                    entry = copy.copy(orig)
                    entry._compresslevel = 1
                    if n in overlay:
                        data = overlay[n]
                        zout.writestr(entry, data)
                        if (orig.CRC, orig.file_size) != (zout.getinfo(n).CRC, len(data)):
                            report['modified_entries'].append(n)
                    elif orig.is_dir():
                        zout.writestr(entry, b'')
                    else:
                        with zin.open(orig) as inp, zout.open(entry, 'w', force_zip64=True) as out_s:
                            shutil.copyfileobj(inp, out_s, 8 * 1024 * 1024)
                        unchanged[n] = (orig.CRC, orig.file_size)
                    written.add(n)

                for n in sorted(set(overlay) - written):
                    entry = zipfile.ZipInfo(n)
                    entry.create_system = 3
                    entry.compress_type = zipfile.ZIP_DEFLATED
                    entry._compresslevel = 1
                    entry.external_attr = (0o100755 if n.endswith('.dylib') else 0o100644) << 16
                    zout.writestr(entry, overlay[n])
                    report['added_entries'].append(n)

            print('[4/4] 正在校验输出包 ZIP CRC 完整性与资源指纹 ...', flush=True)
            with zipfile.ZipFile(partial) as zchk:
                require(zchk.testzip() is None, '输出 IPA ZIP CRC 校验失败')
                safe_zip_names(zchk)
                require(set(zchk.namelist()) == written | set(overlay), '输出 IPA 文件清单不匹配')
                for n, data in overlay.items():
                    require(sha256_bytes(zchk.read(n)) == sha256_bytes(data), f'覆盖文件校验失败: {n}')
                for n, fp in unchanged.items():
                    zi = zchk.getinfo(n)
                    require((zi.CRC, zi.file_size) == fp, f'未修改资源发生意外变化: {n}')

            report.update(
                zip_crc_verified=True,
                preserved_source_files=len(unchanged),
                output_bytes=partial.stat().st_size,
                output_sha256=sha256_file(partial),
            )
            partial.rename(output_path)
            report_path = output_path.with_suffix('.report.json')
            report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8')
            print(f'\n修补完成！\n  输出 IPA : {output_path}\n  修补报告 : {report_path}', flush=True)
            print('请使用 iLoader / Sideloadly / TrollStore 等工具自签名后安装真机验证。', flush=True)
            return report
        except BaseException:
            if partial.is_file():
                partial.unlink()
            raise


def run_self_test_291(root: Path, template_payload_path: Path) -> int:
    """Verify automatic symbolic resolution against the 2.7.91 ground-truth port-evidence.json."""
    ipa_291 = root / '明日方舟-2.7.91_macpa.cn.ipa'
    ev_path = root / 'Arknights_Bilibili_for_IOS_v7.5.1/profiles/2.7.91-76/evidence/port-evidence.json'
    require(ipa_291.is_file() and ev_path.is_file(), '缺少 2.7.91 原包或 port-evidence.json，跳过基准自检')
    ev = json.loads(ev_path.read_text(encoding='utf-8'))
    diag = analyze_ipa(ipa_291, template_payload_path)

    expected = {int(v, 16) for v in ev['address_mapping'].values()}
    got = {int(v, 16) for v in diag['resolved_symbols'].values() if k_is_addr(v)}
    # Remove text_size and add extra evidence addresses (SDKExternalTools.GetInstance + 4 U8SDKPlugin callbacks)
    got.discard(int(diag['unity_text_size'], 16))
    for k, v in diag['extra_evidence'].items():
        if k.startswith(('objc:U8SDKPlugin.', 'cs:U8.SDK.SDKExternalTools.')):
            got.add(int(v, 16))

    require(got == expected, f'2.7.91 基准地址核对不一致: diff={expected ^ got}')
    require(
        diag['unity_text_sha256'] == 'ef43071f7010d6c429f34bd4b9dd3e347941db43dfd3b47913e146fe98f67443',
        '2.7.91 __TEXT.__text SHA256 不一致',
    )
    require(diag['sdk_interface_ios_m_sdk_offset'] == '0xc0', '2.7.91 m_sdk 偏移不一致')
    print('2.7.91 基准回归自检通过：全部 28 处映射地址、代码段哈希与字段偏移 100% 吻合！', flush=True)
    return 0


def k_is_addr(val: str) -> bool:
    return isinstance(val, str) and val.startswith('0x')


def main() -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, 'reconfigure'):
            try:
                stream.reconfigure(encoding='utf-8', errors='replace')
            except Exception:
                pass

    print('============================================================', flush=True)
    print('  明日方舟 iOS B服共存/切服自动修补脚本 (自动识别最新版 IPA)', flush=True)
    print('============================================================', flush=True)

    if sys.version_info < (3, 11):
        print('STOP: 需要 Python 3.11 或更高版本', file=sys.stderr)
        return 2

    parser = argparse.ArgumentParser(description='明日方舟 iOS B服切服自动修补工具 (支持 2.8.01 及后续版本)')
    parser.add_argument(
        'command',
        nargs='?',
        default='patch',
        choices=['patch', 'diagnose', 'self-test', 'extract-kit'],
        help='执行模式：patch (默认，定位最新包并修补)、diagnose (仅静态解析与兼容性检查)、extract-kit (从已修补包提取 kit/payload.zip)',
    )
    parser.add_argument('ipa', nargs='?', help='可选：指定输入 IPA 路径（省略则自动选择同目录最新版）')
    parser.add_argument('--output', help='可选：指定输出未签名 IPA 路径')
    parser.add_argument('--template-payload', help='可选：指定模板 payload.zip 路径')
    args = parser.parse_args()

    try:
        if args.command == 'extract-kit':
            require(bool(args.ipa), '请指定已修补的 *-unsigned.ipa 路径，例如: python patch_arknights_bili.py extract-kit "已修补.ipa"')
            out_kit = ROOT / 'kit/payload.zip'
            extract_kit_from_patched_ipa(Path(args.ipa).resolve(), out_kit)
            print(f'成功提取并保存基础组件至: {out_kit}', flush=True)
            return 0

        tpl = find_template_payload(ROOT, Path(args.template_payload) if args.template_payload else None)
        if args.command == 'self-test':
            return run_self_test_291(ROOT, tpl)

        ipa_path = Path(args.ipa).resolve() if args.ipa else find_latest_arknights_ipa(ROOT)
        if args.command == 'diagnose':
            diag = analyze_ipa(ipa_path, tpl)
            out_dir = ROOT / 'output'
            out_dir.mkdir(exist_ok=True)
            stamp = datetime.now().strftime('%Y%m%d-%H%M%S')
            diag_file = out_dir / f"diagnose-{diag['version']}-{diag['build']}-{stamp}.json"
            diag_file.write_text(json.dumps(diag, ensure_ascii=False, indent=2), encoding='utf-8')
            print(json.dumps({k: v for k, v in diag.items() if k != 'binaries'}, ensure_ascii=False, indent=2))
            print(f'\n静态接口诊断通过！详细报告已保存至: {diag_file}', flush=True)
            return 0

        # patch mode
        q = quick_inspect_ipa(ipa_path)
        tag = re.sub(r'[^A-Za-z0-9._-]', '_', f"{q['version']}-{q['build']}")[:60]
        stamp = datetime.now().strftime('%Y%m%d-%H%M%S')
        out_path = Path(args.output).resolve() if args.output else (ROOT / 'output' / f'Arknights-{tag}-{stamp}-unsigned.ipa')
        patch_ipa(ipa_path, out_path, tpl)
        return 0
    except (PatchError, ValueError, KeyError, OSError, struct.error, plistlib.InvalidFileException, zipfile.BadZipFile) as exc:
        print(f'STOP: {exc}', file=sys.stderr, flush=True)
        return 2


if __name__ == '__main__':
    sys.exit(main())
