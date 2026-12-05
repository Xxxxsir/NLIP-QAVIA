"""One shared call budget per run across local agent processes."""
import contextvars,os,sqlite3
from pathlib import Path
RUN_ID=contextvars.ContextVar('mathsecnet_run_id',default=None)
def reserve():
 run=RUN_ID.get()
 if not run:return
 path=Path(os.getenv('MATHSECNET_BUDGET_DB','runtime/model_budget.sqlite3'));path.parent.mkdir(parents=True,exist_ok=True)
 with sqlite3.connect(path,timeout=15) as db:
  db.execute('CREATE TABLE IF NOT EXISTS calls(run TEXT PRIMARY KEY,used INTEGER,cap INTEGER)')
  db.execute('BEGIN IMMEDIATE');db.execute('INSERT OR IGNORE INTO calls VALUES (?,0,?)',(run,int(os.getenv('MATHSECNET_MODEL_CALL_BUDGET','40'))))
  used,cap=db.execute('SELECT used,cap FROM calls WHERE run=?',(run,)).fetchone()
  if used>=cap:raise RuntimeError('shared model-call budget exhausted')
  db.execute('UPDATE calls SET used=used+1 WHERE run=?',(run,))
def stats(run):
 path=Path(os.getenv('MATHSECNET_BUDGET_DB','runtime/model_budget.sqlite3'))
 if not path.exists():return {'calls':0,'limit':int(os.getenv('MATHSECNET_MODEL_CALL_BUDGET','40'))}
 with sqlite3.connect(path) as db:
  row=db.execute('SELECT used,cap FROM calls WHERE run=?',(run,)).fetchone()
 return {'calls':row[0] if row else 0,'limit':row[1] if row else int(os.getenv('MATHSECNET_MODEL_CALL_BUDGET','40'))}
