"""Plot all six blocks and medians from the three bbr_netns_report CSVs."""
import csv
from pathlib import Path
from statistics import median
import sys
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt

root = Path(sys.argv[1])
fig, axes = plt.subplots(3, 3, figsize=(11, 8), layout='constrained')
for col, (name, title) in enumerate([
        ('fast', '100 / 10  +  30 / 60'), ('slow', '20 / 10  +  80 / 50'),
        ('sustain', '30 / 20  +  10 / 80')]):
    with (root/(name+'.csv')).open() as f:
        rows = list(csv.DictReader(f))
    axes[0, col].set_title(title)
    for i, (key, label) in enumerate([('Mbps', 'Echo goodput (Mbps)'),
                                      ('drops', 'Queue drops, both directions'),
                                      ('cpu_s', 'Client CPU (s)')]):
        ax = axes[i, col]
        for x, (cc, color) in enumerate(zip(['bbr2+', 'bbr3', 'bbr3-delay'],
                                             ['#516477', '#b24813', '#007868'])):
            vals = [float(r[key]) for r in rows if r['cc'] == cc]
            if not vals:
                ax.text(x, .05, 'n/a', ha='center', transform=ax.get_xaxis_transform())
                continue
            ax.scatter([x + .055*(j-2.5) for j in range(len(vals))], vals, color=color)
            ax.hlines(median(vals), x-.3, x+.3, color=color, lw=2)
        ax.set_xticks(range(3), ['v2+', 'v3', 'v3-delay'])
        ax.set_ylim(bottom=0)
        ax.grid(axis='y', alpha=.2)
        if col == 0:
            ax.set_ylabel(label)
fig.suptitle('MinRTT   |   Path A + Path B  (Mbps / ms RTT)   |   Dots show trials, lines show medians')
fig.savefig(root/'comparison.png', dpi=150)
