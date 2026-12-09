# Run ONLY with the restricted trustvault_app role's DATABASE_URL. Never put credentials in this file.
import os
from sqlalchemy import create_engine, text

engine = create_engine(os.environ["DATABASE_URL"])
for q in ["UPDATE audit_log SET action = 'x' WHERE id = 1",
          "DELETE FROM audit_log WHERE id = 1",
          "TRUNCATE audit_log"]:
    with engine.connect() as c:
        try:
            c.execute(text(q))
            c.commit()
            print("NOT BLOCKED:", q)
        except Exception as e:
            print("BLOCKED:", q, "->", type(e).__name__)