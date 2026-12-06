#!/usr/bin/env python3
"""Print the CVSS 4.0 base score of a vector: cvss_score.py 'CVSS:4.0/AV:N/...'"""
import sys
from cvss import CVSS4
v = CVSS4(sys.argv[1])
print(v.base_score, v.severity)
