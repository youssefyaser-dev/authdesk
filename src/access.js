// Role based access: roles list permissions, may inherit from other roles. "*" matches everything, "docs:*" matches a prefix.
export class Access {
  constructor(roles) { this.roles = roles; }
  permissions(role, seen = new Set()) {
    if (seen.has(role)) throw new Error(`Role loop at "${role}"`);
    const r = this.roles[role]; if (!r) return new Set(); seen.add(role);
    const out = new Set(r.can || []); for (const parent of r.inherits || []) for (const p of this.permissions(parent, new Set(seen))) out.add(p);
    return out;
  }
  can(roles, perm) {
    return [].concat(roles).some((role) => [...this.permissions(role)].some((p) => p === '*' || p === perm || (p.endsWith(':*') && perm.startsWith(p.slice(0, -1)))));
  }
}

// Blocks a key after `max` failures inside `windowMs`.
export class RateLimiter {
  constructor({ max = 5, windowMs = 60000, now = () => Date.now() } = {}) { Object.assign(this, { max, windowMs, now }); this.hits = new Map(); }
  _recent(k) { const t = this.now(); const l = (this.hits.get(k) || []).filter((x) => t - x < this.windowMs); this.hits.set(k, l); return l; }
  allowed(k) { return this._recent(k).length < this.max; }
  fail(k) { this._recent(k).push(this.now()); return this.allowed(k); }
  success(k) { this.hits.delete(k); }
  retryAfter(k) { const l = this._recent(k); return l.length < this.max ? 0 : Math.ceil((l[0] + this.windowMs - this.now()) / 1000); }
}
