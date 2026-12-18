import { Request, Response } from 'express';
import { Pool } from 'pg';
const pool: Pool = new Pool();
export function handle(req: Request, res: Response): void {
  pool.query('SELECT ' + req.params.id);
  res.send(req.query.name);
}
const handler = (req: Request, res: Response) => res.json(req.body);
class C { constructor(private db: Pool) {} run(q: string) { this.db.query(q); } }
