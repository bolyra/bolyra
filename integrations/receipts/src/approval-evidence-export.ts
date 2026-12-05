/**
 * Writes an approval evidence export to disk.
 *
 * Internal to the bolyra-approval-evidence command; not exported from the
 * package index.
 *
 * The files are written into a private staging directory next to the
 * destination and the whole directory is then published with one rename. A
 * rename onto a directory succeeds only when that directory is empty, so a
 * destination that gained content after the emptiness check is refused, never
 * merged into or overwritten. On any failure only the private staging
 * directory is removed: nothing at the destination is ever deleted, so a file
 * another writer placed there is safe, and a write that fails part-way leaves
 * no partial output behind.
 */

import * as fs from 'fs';
import * as path from 'path';

/** The filesystem calls used, injectable so failures can be exercised in tests. */
export interface ExportIo {
  existsSync: typeof fs.existsSync;
  statSync: typeof fs.statSync;
  readdirSync: typeof fs.readdirSync;
  mkdirSync: typeof fs.mkdirSync;
  mkdtempSync: typeof fs.mkdtempSync;
  writeFileSync: typeof fs.writeFileSync;
  renameSync: typeof fs.renameSync;
  rmSync: typeof fs.rmSync;
}

export interface ExportFile {
  /** A plain file name: no directory separators. */
  name: string;
  content: string;
}

export class ExportWriteError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ExportWriteError';
  }
}

function failureCode(e: unknown): string {
  const code = typeof e === 'object' && e !== null ? (e as { code?: unknown }).code : undefined;
  return typeof code === 'string' ? code : 'unexpected filesystem error';
}

/**
 * Supported on Linux and macOS only. The guarantees above rest on POSIX
 * behavior: rename() onto an empty directory, and a staging directory created
 * with owner-only permissions. Windows offers neither (a move onto an existing
 * directory fails, and a new directory inherits its parent's access list), so
 * the export refuses to start there instead of running with weaker guarantees.
 */
export function publishEvidenceExport(
  out: string,
  files: readonly ExportFile[],
  io: ExportIo = fs,
  platform: string = process.platform,
): void {
  if (platform === 'win32') {
    throw new ExportWriteError('export is supported on Linux and macOS only; run it there or under WSL');
  }
  for (const file of files) {
    if (file.name === '' || file.name === '.' || file.name === '..' || file.name !== path.basename(file.name) || /[\\/]/.test(file.name)) {
      throw new ExportWriteError(`not a plain file name: ${JSON.stringify(file.name)}`);
    }
  }
  const destination = path.resolve(out);
  const parent = path.dirname(destination);

  // An early, readable refusal. The rename below is what actually enforces it.
  try {
    if (io.existsSync(destination)) {
      if (!io.statSync(destination).isDirectory()) throw new ExportWriteError(`--out exists and is not a directory: ${out}`);
      if (io.readdirSync(destination).length > 0) throw new ExportWriteError(`--out directory is not empty: ${out}`);
    }
  } catch (e) {
    if (e instanceof ExportWriteError) throw e;
    throw new ExportWriteError(`cannot inspect --out ${out}: ${failureCode(e)}`);
  }

  let staging: string | undefined;
  try {
    io.mkdirSync(parent, { recursive: true });
    staging = io.mkdtempSync(path.join(parent, '.bolyra-approval-evidence-'));
    for (const file of files) {
      io.writeFileSync(path.join(staging, file.name), file.content, { flag: 'wx' });
    }
    // Atomic publish. Fails if the destination is a non-empty directory or is not a directory.
    io.renameSync(staging, destination);
    staging = undefined;
  } catch (e) {
    throw new ExportWriteError(`cannot write to --out ${out}: ${failureCode(e)}`);
  } finally {
    if (staging !== undefined) {
      try {
        io.rmSync(staging, { recursive: true, force: true });
      } catch {
        // The staging directory is private to this run; nothing else to do.
      }
    }
  }
}
