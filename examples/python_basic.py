#!/usr/bin/env python3
"""Same shape as jsd-solver-nodejs Normal Usage."""

from jsd_solver import CloudflareJSDSolver

solver = CloudflareJSDSolver()
# Optional: proxy= "http://user:pass@host:port"
cf_clearance = solver.generate_cf_clearance("https://www.coinspot.com.au/register")
print(cf_clearance)
