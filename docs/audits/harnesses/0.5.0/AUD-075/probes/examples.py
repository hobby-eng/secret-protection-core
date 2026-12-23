"""Type-checks every fenced Rust example of docs/API.md against the compiled metadata of the
library, one rustc call each, no code generated. Run in the repository, after a check
or a clippy run of each target: `python3 -I examples.py SCRATCH host x86_64-pc-windows-msvc ...`."""
import glob, json, os, re, subprocess, sys, time
ROOT, OUT = os.getcwd(), os.path.abspath(sys.argv[1])
os.makedirs(OUT, exist_ok=True)
lines = open(ROOT + '/docs/API.md').read().split('\n')
blocks, start = [], None
for n, line in enumerate(lines, 1):
    if start is None and re.match(r'```rust', line): start, body, info = n, [], line[3:]
    elif start is not None and line.startswith('```'):
        blocks.append((start, info, '\n'.join(body))); start = None
    elif start is not None: body.append(line)
print(len(blocks), 'blocks at', [b[0] for b in blocks])
for target in sys.argv[2:]:
    base = f'{ROOT}/target/' + ('' if target == 'host' else target + '/') + 'debug/build'
    metas = [m for m in glob.glob(base + '/secret-protection-core/*/out/lib*.rmeta') if os.path.getsize(m)]
    def features(meta):
        prints = glob.glob(os.path.dirname(os.path.dirname(meta)) + '/fingerprint/*.json')
        found = [json.load(open(p)) for p in prints]
        return [f.get('features') for f in found if 'features' in f]
    metas.sort(key=os.path.getmtime)
    fresh = metas[-6:]
    picked = None
    for meta in reversed(fresh):
        text = str(features(meta))
        if 'fault-injection' in text and 'nfkd' in text: picked = meta; break
    picked = picked or fresh[-1]
    print('==', target, time.strftime('%H:%M', time.localtime(os.path.getmtime(picked))), os.path.basename(picked), features(picked))
    deps = [d for d in glob.glob(base + '/*/*/out') if '/build/secret-protection-core/' not in d]
    if target != 'host':
        deps += [d for d in glob.glob(f'{ROOT}/target/debug/build/*/*/out') if re.search(r'/(proc-macro2|syn|quote|unicode-ident|zeroize_derive|thiserror-impl|enumflags2_derive)/', d)]
    good = []
    for at, info, body in blocks:
        path = f'{OUT}/ex{at}.rs'
        open(path, 'w').write(body + '\n')
        command = ['nice', '-n', '19', 'rustc', '--edition', '2024', '--crate-name', f'ex{at}', '--emit=metadata',
                   '--out-dir', OUT, '--extern', 'secret_protection_core=' + picked]
        if target != 'host': command += ['--target', target]
        command += ['--test'] if '#[test]' in body else (['--crate-type', 'bin'] if 'fn main' in body else ['--crate-type', 'lib'])
        for d in deps: command += ['-L', 'dependency=' + d]
        command.append(path)
        done = subprocess.run(command, capture_output=True, text=True, cwd=ROOT)
        if done.returncode == 0 and 'warning' not in done.stderr: good.append(at)
        else:
            shown = [l for l in done.stderr.split('\n') if re.match(r'(error|warning)|\s+-->', l)]
            print(f'  L{at}: exit {done.returncode}:', ' | '.join(shown[:6])[:600])
    print('  passed:', len(good), good)
