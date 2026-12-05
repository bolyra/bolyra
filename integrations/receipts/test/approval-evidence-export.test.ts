import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { ExportWriteError, publishEvidenceExport, type ExportIo } from '../src/approval-evidence-export';

const FILES = [
  { name: 'receipts.ndjson', content: '{"a":1}\n' },
  { name: 'SUMMARY.md', content: '# summary\n' },
];

let tmp: string;
beforeEach(() => {
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'bolyra-export-test-'));
});
afterEach(() => {
  fs.rmSync(tmp, { recursive: true, force: true });
});

const stagingLeftIn = (dir: string): string[] => fs.readdirSync(dir).filter((n) => n.startsWith('.bolyra-approval-evidence-'));

describe('publishEvidenceExport', () => {
  it('publishes both files into a destination that does not exist yet', () => {
    const out = path.join(tmp, 'nested', 'evidence');
    publishEvidenceExport(out, FILES);
    expect(fs.readdirSync(out).sort()).toEqual(['SUMMARY.md', 'receipts.ndjson']);
    expect(fs.readFileSync(path.join(out, 'receipts.ndjson'), 'utf-8')).toBe('{"a":1}\n');
    expect(stagingLeftIn(path.dirname(out))).toEqual([]);
  });

  it('publishes into an existing empty directory', () => {
    const out = path.join(tmp, 'empty');
    fs.mkdirSync(out);
    publishEvidenceExport(out, FILES);
    expect(fs.readdirSync(out).sort()).toEqual(['SUMMARY.md', 'receipts.ndjson']);
    expect(stagingLeftIn(tmp)).toEqual([]);
  });

  it('refuses a non-empty directory or a file, leaves it untouched and leaves no staging directory', () => {
    const out = path.join(tmp, 'busy');
    fs.mkdirSync(out);
    fs.writeFileSync(path.join(out, 'keep.txt'), 'mine');
    expect(() => publishEvidenceExport(out, FILES)).toThrow(ExportWriteError);
    expect(fs.readdirSync(out)).toEqual(['keep.txt']);
    expect(fs.readFileSync(path.join(out, 'keep.txt'), 'utf-8')).toBe('mine');

    const file = path.join(tmp, 'a-file');
    fs.writeFileSync(file, 'x');
    expect(() => publishEvidenceExport(file, FILES)).toThrow(ExportWriteError);
    expect(fs.readFileSync(file, 'utf-8')).toBe('x');
    expect(stagingLeftIn(tmp)).toEqual([]);
  });

  // Regressions (second code review): a failure after a file was created must not leave partial output,
  // and rollback must never delete anything at the shared destination.
  for (const failOn of ['receipts.ndjson', 'SUMMARY.md']) {
    it(`a write that fails after creating ${failOn} leaves no partial output anywhere`, () => {
      const out = path.join(tmp, 'evidence');
      const io: ExportIo = {
        ...fs,
        writeFileSync: (file, data, options) => {
          fs.writeFileSync(file as string, 'partial', options as fs.WriteFileOptions);
          if (path.basename(file as string) === failOn) {
            throw Object.assign(new Error('no space left on device'), { code: 'ENOSPC' });
          }
          fs.writeFileSync(file as string, data as string);
        },
      };
      expect(() => publishEvidenceExport(out, FILES, io)).toThrow(/ENOSPC/);
      expect(fs.existsSync(out)).toBe(false);
      expect(stagingLeftIn(tmp)).toEqual([]);
    });
  }

  it('a destination that fills up after the check is never overwritten or cleaned up', () => {
    const out = path.join(tmp, 'raced');
    fs.mkdirSync(out);
    const io: ExportIo = {
      ...fs,
      renameSync: (from, to) => {
        // Another writer gets there between the emptiness check and the publish.
        fs.writeFileSync(path.join(out, 'receipts.ndjson'), 'theirs');
        fs.renameSync(from, to);
      },
    };
    expect(() => publishEvidenceExport(out, FILES, io)).toThrow(ExportWriteError);
    expect(fs.readdirSync(out)).toEqual(['receipts.ndjson']);
    expect(fs.readFileSync(path.join(out, 'receipts.ndjson'), 'utf-8')).toBe('theirs');
    expect(stagingLeftIn(tmp)).toEqual([]);
  });

  // Regression (third code review): the guarantees rest on POSIX rename and private mkdtemp directories.
  it('refuses to run on Windows before touching the filesystem', () => {
    const out = path.join(tmp, 'windows');
    expect(() => publishEvidenceExport(out, FILES, fs, 'win32')).toThrow(/Linux and macOS/);
    expect(fs.existsSync(out)).toBe(false);
    expect(fs.readdirSync(tmp)).toEqual([]);
  });

  it('rejects file names that are not plain names', () => {
    expect(() => publishEvidenceExport(path.join(tmp, 'x'), [{ name: '../escape', content: '' }])).toThrow(ExportWriteError);
    expect(() => publishEvidenceExport(path.join(tmp, 'x'), [{ name: 'a/b', content: '' }])).toThrow(ExportWriteError);
  });
});
