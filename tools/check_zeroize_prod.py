#!/usr/bin/env python3
"""Check generated volatile stores and exercise real -prod wipes on Linux x86-64."""

import argparse
import os
from pathlib import Path
import platform
import re
import shlex
import shutil
import subprocess
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / 'tools' / 'zeroize'
SHA_WIPE = 'primitives__Sha256Ctx__zeroize'
IDENTITY_RELEASES = {
    'identity__sign_hs256_token': 'mac',
    'identity__TokenVerifier__verify_hs256': 'expected_mac',
    'identity__SessionStore__create': 'raw',
}


def require(condition, message):
    if not condition:
        raise SystemExit(f'zeroize-prod: {message}')


def c_body(source, pattern):
    match = re.search(rf'^{pattern}\s*\{{\n(.*?)^\}}', source, re.M | re.S)
    require(match, f'missing generated C body for {pattern}')
    return match[1]


def check_generated_c(path, module):
    source = path.read_text(encoding='utf-8')
    byte = c_body(source, r'struct memory__VolatileByte')
    raw = c_body(source, r'[^\n]*void memory__zeroize_raw_bytes\([^)\n]*\)')
    require(re.fullmatch(r'\s*volatile u8 value;\s*', byte)
            and re.search(r'memory__VolatileByte\* p =', raw)
            and '((p)[i]).value = 0;' in raw,
            f'{module}: backing-buffer store is not through a volatile byte lvalue')
    if module == 'primitives':
        sha = c_body(source, rf'[^\n]*void {SHA_WIPE}\([^)\n]*\)')
        storage = c_body(source, r'struct primitives__Sha256Ctx')
        for field in ('u64 total;', 'i64 buf_len;'):
            require(field in storage, f'{SHA_WIPE}: scalar metadata width changed: {field}')
        for field, width in [('state', 32), ('buf', 8)]:
            word = c_body(source, rf'struct primitives__VolatileU{width}')
            require(re.fullmatch(rf'\s*volatile u{width} v;\s*', word)
                    and re.search(rf'primitives__VolatileU{width} {field}\[\d+\];', storage)
                    and re.search(rf'\(c->{field}\[.+?\]\)\.v = 0;', sha),
                    f'{SHA_WIPE}: {field} store is not through a volatile lvalue')
    print(f'[zeroize-prod] {module}: generated C volatile stores verified', flush=True)


def check_sha_machine_stores(binary):
    output = subprocess.check_output(
        ['objdump', '-d', '-M', 'intel', '--no-show-raw-insn', f'--disassemble={SHA_WIPE}', binary],
        text=True,
    )
    # Ordinary metadata writes are 64 bits on this target. Require actual
    # explicit zeroing stores for both the byte buffer and the 32-bit state.
    stores = set(re.findall(r'^\s*[0-9a-f]+:\s+mov\s+(BYTE|DWORD) PTR \[[^]]+\],0x0\s*$', output, re.M))
    require(stores == {'BYTE', 'DWORD'}, f'{SHA_WIPE}: optimized byte/word zero stores missing')
    print('[zeroize-prod] Sha256Ctx.zeroize: native byte and word stores verified', flush=True)


def check_identity_c(work, compiler):
    generated = work / 'identity.c'
    subprocess.run([os.environ['V'], '-W', '-prod', '-gc', 'none', '-cc', compiler, '-nocache',
                    '-o', generated, ROOT / 'identity' / 'identity_test.v'], cwd=ROOT, check=True)
    source = generated.read_text(encoding='utf-8')
    for function, buffer in IDENTITY_RELEASES.items():
        body = c_body(source, rf'[^\n]* {function}\([^)\n]*\)')
        release = rf'array__free\(&{buffer}\);'
        releases = re.findall(release, body)
        wiped = re.findall(rf'primitives__zeroize_bytes\(&{buffer}\);\s*\{{\s*{release}', body)
        require(releases and len(releases) == len(wiped), f'{function}: {buffer} release without wipe')
    print('[zeroize-prod] identity: generated cleanup paths use the length-bounded wipe', flush=True)


def check_module(work, module, compiler):
    case = work / module
    case.mkdir()
    source = ROOT / module / f'{module}.v'
    (case / source.name).symlink_to(source)
    fixture = case / 'probe_test.v'
    shutil.copyfile(FIXTURES / f'{module}_probe_test.v', fixture)
    observer = work / 'observe_free.o'
    header = shlex.quote(str(FIXTURES / 'observe_free.h'))
    command = [os.environ['V'], '-W', '-prod', '-gc', 'none', '-cc', compiler, '-nocache',
               '-cflags', f'-include {header} -Wl,--wrap=free {shlex.quote(str(observer))}']
    generated = case / 'probe.c'
    subprocess.run([*command, '-o', generated, fixture], cwd=ROOT, check=True)
    check_generated_c(generated, module)
    binary = case / 'probe'
    subprocess.run([*command, '-skip-running', '-o', binary, fixture], cwd=ROOT, check=True)
    if module == 'primitives':
        check_sha_machine_stores(binary)
    subprocess.run([binary], cwd=ROOT, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cc', required=True)
    args = parser.parse_args()
    require(platform.system() == 'Linux' and platform.machine() == 'x86_64',
            'the native probe requires Linux x86-64')
    compiler = shutil.which(args.cc)
    require(compiler, f'compiler not found: {args.cc}')
    require(shutil.which('objdump'), 'objdump not found')
    with TemporaryDirectory(prefix='zeroize-prod-', dir=ROOT / '.build') as directory:
        work = Path(directory)
        # Deliberately outside LTO so link-time observation cannot influence DSE.
        subprocess.run([compiler, '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
                        '-c', FIXTURES / 'observe_free.c', '-o', work / 'observe_free.o'],
                       cwd=ROOT, check=True)
        for module in ('primitives', 'secrets'):
            check_module(work, module, compiler)
        check_identity_c(work, compiler)
    print(f'[zeroize-prod] {args.cc}: optimized wipe probes passed')


if __name__ == '__main__':
    try:
        main()
    except subprocess.CalledProcessError as error:
        raise SystemExit(f'zeroize-prod: command failed ({error.returncode}): {error.cmd[0]}') from None
