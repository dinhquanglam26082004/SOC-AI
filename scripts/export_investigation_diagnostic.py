"""Read-only incident-specific diagnostic export. Run inside the API container."""
import argparse
import json
import os
from pathlib import Path
import sqlite3


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('incident')
    p.add_argument('--db', type=Path)
    p.add_argument('--output', type=Path, required=True)
    args = p.parse_args()
    runtime = Path(os.getenv('RUNTIME_DB_PATH', 'data/soc_runtime.sqlite3'))
    path = (args.db or runtime.with_name('soc_investigations.sqlite3')).resolve()
    if not path.is_file():
        p.error(f'Audit database not found: {path}; inspect RUNTIME_DB_PATH or specify --db')
    db = sqlite3.connect(path.as_uri() + '?mode=ro', uri=True)
    db.row_factory = sqlite3.Row
    try:
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        required = {'investigations','investigation_plans','investigation_tasks','calls','evidence','workflow_steps'}
        if missing := required - tables:
            p.error(f'Wrong database or pre-V2 schema: {path}; missing {sorted(missing)}')
        incident = db.execute('SELECT * FROM investigations WHERE id=?', (args.incident,)).fetchone()
        if incident is None:
            p.error(f'Incident not found in {path}; check the active API container / database')
        result = {'database':str(path),'investigation':dict(incident)}
        for table in sorted(required - {'investigations'}):
            result[table] = [dict(r) for r in db.execute(f'SELECT * FROM {table} WHERE incident_id=?', (args.incident,))]
        # Decode serialized fields for readable diagnostics, without altering the source DB.
        for records in result.values():
            for row in records if isinstance(records,list) else [records] if isinstance(records,dict) else []:
                for key in ('args','result','draft','triage','source_status','summary','report','payload'):
                    if isinstance(row.get(key),str):
                        try: row[key] = json.loads(row[key])
                        except ValueError: pass
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding='utf-8')
        print(f'Exported {args.incident} from {path} to {args.output}')
    finally:
        db.close()


if __name__ == '__main__':
    main()
