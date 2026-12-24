import { DatabaseSync } from 'node:sqlite';
import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';

export interface ReplayStore {
  claim(id: string): boolean;
  close(): void;
}

export function openReplayStore(path: string): ReplayStore {
  if (path !== ':memory:') {
    mkdirSync(dirname(path), { recursive: true });
  }
  const db = new DatabaseSync(path);
  db.exec(`
    CREATE TABLE IF NOT EXISTS seen_events (
      id TEXT PRIMARY KEY,
      seen_at TEXT NOT NULL
    )
  `);
  const insert = db.prepare('INSERT OR IGNORE INTO seen_events (id, seen_at) VALUES (?, ?)');
  return {
    claim(id: string): boolean {
      const result = insert.run(id, new Date().toISOString());
      return Number(result.changes) === 1;
    },
    close(): void {
      db.close();
    }
  };
}
