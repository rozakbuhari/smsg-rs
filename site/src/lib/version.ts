import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

function readWorkspaceVersion(): string {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const cargoTomlPath = path.resolve(here, '../../../Cargo.toml');
  try {
    const cargoToml = fs.readFileSync(cargoTomlPath, 'utf8');
    const wsBlock = cargoToml.match(/\[workspace\.package\]([\s\S]*?)(?:\n\[|$)/);
    const verMatch = wsBlock?.[1]?.match(/^\s*version\s*=\s*"([^"]+)"/m);
    if (verMatch?.[1]) {
      return verMatch[1];
    }
  } catch {
    // Fall back to site/package.json when built outside the repository root.
  }

  const pkgPath = path.resolve(here, '../../package.json');
  const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as { version?: string };
  return pkg.version ?? '0.0.0';
}

export const SMSG_VERSION = readWorkspaceVersion();
export const SMSG_VERSION_TAG = `v${SMSG_VERSION}`;
