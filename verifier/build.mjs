#!/usr/bin/env node
// 🧾 Builds the standalone certificate checker into verifier/dist/:
//
//   typalog-verify.html          one self-contained page: the Rust checker compiled to WebAssembly
//                                and inlined, no network (a Content-Security-Policy forbids it)
//   typalog-verify-<os>-<arch>   the command-line checker for this machine
//   SPEC.md                      what is checked and the formats read
//   examples/*.json              a valid bundle and a forged one, to try both
//   SHA256SUMS                   a hash of each file, to compare with the published ones
//
// Everything is built from vault/ at this commit; nothing is fetched. Run: node verifier/build.mjs
// Needs cargo, wasm-pack and the wasm32-unknown-unknown target (see vault/README.md).

import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, '..');
const vault = join(root, 'vault');
const dist = join(here, 'dist');
const sha256 = (buf) => createHash('sha256').update(buf).digest('hex');

rmSync(dist, { recursive: true, force: true });
mkdirSync(join(dist, 'examples'), { recursive: true });

// 1. The page: wasm-pack's no-modules build, glue and module inlined.
const wasmOut = mkdtempSync(join(tmpdir(), 'typalog-verify-'));
execFileSync(
	'wasm-pack',
	['build', '--target', 'no-modules', '--release', '--out-dir', wasmOut, '--out-name', 'typalog_vault'],
	{ cwd: vault, stdio: 'inherit' }
);
const glue = readFileSync(join(wasmOut, 'typalog_vault.js'), 'utf8');
const wasm = readFileSync(join(wasmOut, 'typalog_vault_bg.wasm'));
rmSync(wasmOut, { recursive: true, force: true });

const version = (() => {
	try {
		return execFileSync('git', ['rev-parse', '--short', 'HEAD'], { cwd: root }).toString().trim();
	} catch {
		return 'unversioned';
	}
})();

const page = readFileSync(join(here, 'page.html'), 'utf8')
	.replace('/*__GLUE__*/', () => glue)
	.replace('__WASM_B64__', () => wasm.toString('base64'))
	.replace('__WASM_SHA__', () => sha256(wasm))
	.replace('__VERSION__', () => version);
writeFileSync(join(dist, 'typalog-verify.html'), page);

// 2. The command-line checker for this machine.
execFileSync('cargo', ['build', '--release', '--bin', 'typalog-verify'], { cwd: vault, stdio: 'inherit' });
const os = { darwin: 'macos', win32: 'windows' }[process.platform] ?? process.platform;
const ext = process.platform === 'win32' ? '.exe' : '';
copyFileSync(
	join(vault, 'target', 'release', `typalog-verify${ext}`),
	join(dist, `typalog-verify-${os}-${process.arch}${ext}`)
);

// 3. The spec and the examples.
copyFileSync(join(here, 'SPEC.md'), join(dist, 'SPEC.md'));
for (const name of ['anchored-bundle.json', 'forged-anchor-bundle.json']) {
	copyFileSync(join(vault, 'tests', 'fixtures', name), join(dist, 'examples', name));
}

// 4. Hashes of everything published.
const files = [
	...readdirSync(dist).filter((f) => f !== 'examples'),
	...readdirSync(join(dist, 'examples')).map((f) => `examples/${f}`)
].sort();
writeFileSync(
	join(dist, 'SHA256SUMS'),
	files.map((f) => `${sha256(readFileSync(join(dist, f)))}  ${f}`).join('\n') + '\n'
);

console.log(`\nverifier/dist (${version}):\n${files.map((f) => `  ${f}`).join('\n')}\n  SHA256SUMS`);
