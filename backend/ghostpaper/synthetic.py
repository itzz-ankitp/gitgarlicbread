"""Deterministic synthetic question-bank generator for the demonstration
environment. Every question is parameterised, has a computed correct answer
and plausible distractors, and carries a calibrated Rasch difficulty.

Bank shape (fixed by the problem statement):
  10 topics x 300 = 3,000 questions; 40 setters x 75 questions.
  Setter s writes 8 items in topic t when (s + t) is even, else 7.
"""
from __future__ import annotations

import math
import random

TOPICS = [
    ("T01", "Arithmetic & Percentages"),
    ("T02", "Algebra"),
    ("T03", "Geometry & Mensuration"),
    ("T04", "Probability & Statistics"),
    ("T05", "Physics"),
    ("T06", "Chemistry"),
    ("T07", "Biology"),
    ("T08", "Computer Science"),
    ("T09", "Logical Reasoning"),
    ("T10", "Economics & Finance"),
]

NAMES = """Aarav Meera Kabir Ishita Rohan Ananya Vikram Priya Arjun Kavya Siddharth Diya Nikhil Tara Rahul Sneha
Aditya Pooja Karan Nisha Varun Riya Manish Swati Harsh Leela Omkar Zoya Pranav Farah Dev Aisha Yash Neha Gaurav Ira
Tanvi Raghav Mira Kunal Sana Vivek Lavanya Imran Shreya Abhay Trisha Naveen Esha Ritesh Gita Samir Uma Jatin Bela
Chetan Divya Faisal Hema Irfan Jaya Kiran Lata Mohan Nandini Om Pallavi Qasim Rekha Suresh Tejas Usha Vinod Waqar""".split()
PLACES = """Nashik Mysuru Udaipur Kochi Shillong Bhopal Guwahati Madurai Jodhpur Surat Ranchi Raipur Dehradun Puducherry
Vadodara Agartala Tezpur Hubballi Warangal Kota Ajmer Thanjavur Kozhikode Gaya Patiala Siliguri Jammu Imphal Aizawl
Belagavi Nagpur Indore Mangaluru Tirupati Vellore Erode Salem Jhansi Gwalior Rourkela Bikaner Kurnool Bhuj Panaji
Darjeeling Ooty Leh Hampi Karwar Kohima""".split()
LABS = ["field station", "science club", "district lab", "community workshop", "survey office", "research cell", "training centre",
        "observatory", "cooperative", "museum annex", "civic office", "school lab", "repair depot", "seed bank", "data cell"]
ITEMS = ["notebooks", "lanterns", "saplings", "solar lamps", "water filters", "bicycles", "textbooks", "seed packets", "blankets",
         "microscopes", "calculators", "first-aid kits", "rain gauges", "clay pots", "tool kits", "maps", "batteries", "kites"]


def _opts(rng: random.Random, correct, fmt=lambda v: f"{v}", spread=None):
    """Return (options, answer_index) with three distinct distractors."""
    vals = {fmt(correct)}
    out = [correct]
    tries = 0
    while len(out) < 4 and tries < 200:
        tries += 1
        if isinstance(correct, int):
            d = correct + rng.choice([-1, 1]) * rng.randint(1, max(2, spread or max(3, abs(correct) // 5 + 2)))
        else:
            d = round(correct * rng.choice([0.5, 0.75, 0.8, 0.9, 1.1, 1.25, 1.5, 2.0]) + rng.choice([-1, 1]) * rng.random() * (spread or 1), 2)
        if fmt(d) not in vals and (not isinstance(d, (int, float)) or d >= 0 or correct < 0):
            vals.add(fmt(d))
            out.append(d)
    rng.shuffle(out)
    return [fmt(v) for v in out], out.index(correct)


def _ctx(rng):
    return rng.choice(NAMES), rng.choice(PLACES), rng.choice(LABS), rng.choice(ITEMS)


def t01(rng):
    n, p, l, it = _ctx(rng)
    k = rng.randrange(5)
    if k == 0:
        a, pct = rng.randint(120, 980), rng.choice([5, 8, 12, 15, 18, 22, 25, 35, 40])
        ans = round(a * pct / 100, 2)
        return (f"At the {p} {l}, {n} counts {a} {it} and finds that {pct}% of them are damaged. How many {it} are damaged?",) + _opts(rng, ans, lambda v: f"{v:g}", spread=a * 0.05), 0.1 * pct / 10 - 1.0
    if k == 1:
        c, up = rng.randint(200, 900), rng.choice([10, 12, 15, 20, 25, 30])
        dn = rng.choice([5, 10, 15, 20])
        ans = round(c * (1 + up / 100) * (1 - dn / 100), 2)
        return (f"{n} of {p} marks the price of {it} {up}% above the cost of Rs {c} and then offers a {dn}% discount. What is the final selling price in rupees?",) + _opts(rng, ans, lambda v: f"Rs {v:g}", spread=c * 0.08), 0.3
    if k == 2:
        a, b = rng.randint(3, 15), rng.randint(3, 15)
        tot = (a + b) * rng.randint(6, 40)
        ans = tot * a // (a + b)
        return (f"A batch of {tot} {it} at the {p} {l} is shared between two groups in the ratio {a}:{b}. How many does the first group, led by {n}, receive?",) + _opts(rng, ans), -0.4
    if k == 3:
        w, d1, d2 = rng.randint(4, 18), rng.randint(6, 30), rng.randint(6, 30)
        ans = round(w * d1 / d2, 2)
        return (f"{w} volunteers led by {n} pack the {it} of the {p} {l} in {d1} days. Working at the same rate, how many volunteers are needed to finish in {d2} days?",) + _opts(rng, ans, lambda v: f"{v:g}", spread=3), 0.6
    old, new = rng.randint(150, 600), rng.randint(150, 600)
    if old == new:
        new += 37
    ans = round((new - old) / old * 100, 2)
    return (f"The {p} {l} used {old} {it} last term and {new} this term, according to {n}. What is the percentage change?",) + _opts(rng, ans, lambda v: f"{v:g}%", spread=8), 0.2


def t02(rng):
    n, p, l, it = _ctx(rng)
    k = rng.randrange(5)
    if k == 0:
        a, x, b = rng.randint(2, 19), rng.randint(-12, 25), rng.randint(-40, 60)
        c = a * x + b
        return (f"{n} from {p} writes the equation {a}x {'+' if b >= 0 else '-'} {abs(b)} = {c} on the board of the {l}. What is x?",) + _opts(rng, x, spread=6), -0.8
    if k == 1:
        r1, r2 = rng.randint(-9, 12), rng.randint(-9, 12)
        s, pr = r1 + r2, r1 * r2
        ans = r1 * r1 + r2 * r2
        return (f"The roots of x^2 {'-' if s >= 0 else '+'} {abs(s)}x {'+' if pr >= 0 else '-'} {abs(pr)} = 0 are used by {n} in the {p} {l}. What is the sum of the squares of the roots?",) + _opts(rng, ans, spread=10), 0.9
    if k == 2:
        a1, d, m = rng.randint(-10, 30), rng.randint(2, 13), rng.randint(8, 40)
        ans = a1 + (m - 1) * d
        return (f"An arithmetic progression recorded by {n} at {p} starts at {a1} with common difference {d}. What is its term number {m}?",) + _opts(rng, ans, spread=d * 2), -0.2
    if k == 3:
        x, y = rng.randint(-8, 15), rng.randint(-8, 15)
        a, b, c, d = rng.randint(1, 9), rng.randint(1, 9), rng.randint(1, 9), rng.randint(1, 9)
        if a * d == b * c:
            d += 1
        return (f"{n} sets up the system {a}x + {b}y = {a * x + b * y} and {c}x + {d}y = {c * x + d * y} for the {it} audit at {p}. What is x + y?",) + _opts(rng, x + y, spread=5), 0.5
    base, e = rng.choice([2, 3, 5]), rng.randint(3, 9)
    v = base**e
    return (f"In a puzzle posted at the {p} {l}, {n} asks: if {base}^k = {v}, what is k?",) + _opts(rng, e, spread=3), -0.5


def t03(rng):
    n, p, l, it = _ctx(rng)
    k = rng.randrange(5)
    if k == 0:
        a, b = rng.randint(3, 40), rng.randint(3, 40)
        ans = a * b
        return (f"The floor of the {p} {l} measured by {n} is a rectangle {a} m by {b} m. What is its area in square metres?",) + _opts(rng, ans, spread=max(4, ans // 8)), -1.2
    if k == 1:
        r = rng.randint(2, 30)
        ans = round(math.pi * r * r, 2)
        return (f"{n} designs a circular display for {it} at {p} with radius {r} cm. What is its area in cm^2 (use pi = 3.14159)?",) + _opts(rng, ans, lambda v: f"{v:g}", spread=r), 0.0
    if k == 2:
        m = rng.randint(2, 12)
        a, b = 3 * m, 4 * m
        return (f"A ramp at the {p} {l} has a horizontal run of {b} m and a rise of {a} m, as surveyed by {n}. What is the length of the ramp in metres?",) + _opts(rng, 5 * m, spread=4), 0.2
    if k == 3:
        a, b, c = rng.randint(2, 20), rng.randint(2, 20), rng.randint(2, 20)
        return (f"{n} stores {it} at {p} in a box of {a} cm x {b} cm x {c} cm. What is its volume in cm^3?",) + _opts(rng, a * b * c, spread=max(5, a * b * c // 7)), -0.6
    ang1, ang2 = rng.randint(20, 80), rng.randint(20, 80)
    return (f"In a triangular plot mapped by {n} near {p}, two angles are {ang1} and {ang2} degrees. What is the third angle in degrees?",) + _opts(rng, 180 - ang1 - ang2, spread=12), -0.9


def t04(rng):
    n, p, l, it = _ctx(rng)
    k = rng.randrange(5)
    if k == 0:
        r, g = rng.randint(2, 12), rng.randint(2, 12)
        ans = round(r / (r + g), 4)
        return (f"A bag at the {p} {l} holds {r} red and {g} green tokens. {n} draws one at random. What is the probability it is red?",) + _opts(rng, ans, lambda v: f"{v:.4f}", spread=0.1), -0.3
    if k == 1:
        xs = [rng.randint(10, 99) for _ in range(rng.choice([5, 6, 7]))]
        ans = round(sum(xs) / len(xs), 2)
        return (f"{n} records daily counts of {it} at {p}: {', '.join(map(str, xs))}. What is the mean?",) + _opts(rng, ans, lambda v: f"{v:g}", spread=6), -0.7
    if k == 2:
        xs = sorted(rng.randint(10, 99) for _ in range(rng.choice([5, 7, 9])))
        sh = xs[:]
        rng.shuffle(sh)
        return (f"Scores logged by {n} in the {p} {l} quiz are {', '.join(map(str, sh))}. What is the median?",) + _opts(rng, xs[len(xs) // 2], spread=8), -0.1
    if k == 3:
        nn, kk = rng.randint(5, 12), rng.randint(2, 4)
        ans = math.comb(nn, kk)
        return (f"{n} must choose {kk} of {nn} volunteers from {p} to deliver {it}. How many different teams are possible?",) + _opts(rng, ans, spread=max(5, ans // 6)), 0.7
    pa, pb = rng.choice([0.2, 0.3, 0.4, 0.5, 0.6]), rng.choice([0.25, 0.35, 0.45, 0.55, 0.7])
    ans = round(pa + pb - pa * pb, 4)
    return (f"At {p}, independent events A and B observed by {n} have P(A) = {pa} and P(B) = {pb}. What is P(A or B)?",) + _opts(rng, ans, lambda v: f"{v:.4f}", spread=0.1), 1.1


def t05(rng):
    n, p, l, it = _ctx(rng)
    k = rng.randrange(5)
    if k == 0:
        m, a = rng.randint(2, 60), rng.randint(2, 15)
        return (f"{n} pushes a trolley of {it} with mass {m} kg at the {p} {l}, giving it an acceleration of {a} m/s^2. What net force in newtons acts on it?",) + _opts(rng, m * a, spread=max(5, m * a // 6)), -0.9
    if k == 1:
        u, a, t = rng.randint(0, 20), rng.randint(1, 9), rng.randint(2, 12)
        ans = u * t + a * t * t / 2
        return (f"A cart released by {n} at {p} starts at {u} m/s and accelerates uniformly at {a} m/s^2 for {t} s. What distance does it cover in metres?",) + _opts(rng, ans, lambda v: f"{v:g}", spread=10), 0.6
    if k == 2:
        v, r = rng.randint(3, 48), rng.randint(2, 24)
        ans = round(v / r, 3)
        return (f"A circuit built by {n} in the {p} {l} has a {v} V supply across a {r} ohm resistor. What current flows, in amperes?",) + _opts(rng, ans, lambda v: f"{v:g}", spread=0.5), -0.2
    if k == 3:
        m, h = rng.randint(2, 40), rng.randint(2, 30)
        ans = round(m * 9.8 * h, 1)
        return (f"{n} lifts a crate of {it} of mass {m} kg onto a shelf {h} m high at {p}. What gravitational potential energy, in joules, does it gain? (g = 9.8 m/s^2)",) + _opts(rng, ans, lambda v: f"{v:g}", spread=40), 0.1
    f, lam = rng.randint(100, 900), rng.choice([0.25, 0.4, 0.5, 0.75, 1.2, 1.5])
    ans = round(f * lam, 2)
    return (f"A tuning experiment by {n} at the {p} {l} produces a wave of frequency {f} Hz and wavelength {lam} m. What is the wave speed in m/s?",) + _opts(rng, ans, lambda v: f"{v:g}", spread=30), 0.4


ELEMS = [("NaCl", 58.44), ("H2O", 18.02), ("CO2", 44.01), ("CaCO3", 100.09), ("NaOH", 40.0), ("HCl", 36.46), ("KCl", 74.55), ("C6H12O6", 180.16), ("NH3", 17.03), ("H2SO4", 98.08)]


def t06(rng):
    n, p, l, it = _ctx(rng)
    k = rng.randrange(5)
    if k == 0:
        f, mm = rng.choice(ELEMS)
        g = round(mm * rng.choice([0.25, 0.5, 0.75, 1.5, 2, 2.5, 3]), 2)
        ans = round(g / mm, 3)
        return (f"{n} weighs {g} g of {f} (molar mass {mm} g/mol) in the {p} {l}. How many moles is this?",) + _opts(rng, ans, lambda v: f"{v:g}", spread=0.4), -0.1
    if k == 1:
        mol, vol = rng.choice([0.1, 0.2, 0.25, 0.5, 0.75, 1.0, 1.5]), rng.choice([0.25, 0.5, 1.0, 2.0, 2.5])
        ans = round(mol / vol, 3)
        return (f"At {p}, {n} dissolves {mol} mol of solute to make {vol} L of solution. What is the molarity in mol/L?",) + _opts(rng, ans, lambda v: f"{v:g}", spread=0.3), 0.3
    if k == 2:
        e = rng.randint(1, 13)
        return (f"A sample tested by {n} at the {p} {l} has hydrogen-ion concentration 1e-{e} mol/L. What is its pH?",) + _opts(rng, e, spread=3), -0.4
    if k == 3:
        p1, v1, v2 = rng.randint(1, 6), rng.choice([2, 3, 4, 6, 8, 12]), rng.choice([1, 2, 3, 4, 6])
        ans = round(p1 * v1 / v2, 3)
        return (f"{n} compresses a gas at constant temperature in the {p} {l} from {v1} L at {p1} atm to {v2} L. What is the new pressure in atm?",) + _opts(rng, ans, lambda v: f"{v:g}", spread=1), 0.5
    z = rng.randint(3, 30)
    ans = z
    return (f"A neutral atom catalogued by {n} at {p} has {z} protons and {z + rng.randint(0, 6)} neutrons. How many electrons does it have?",) + _opts(rng, ans, spread=4), -1.0


def t07(rng):
    n, p, l, it = _ctx(rng)
    k = rng.randrange(5)
    if k == 0:
        cross = rng.choice([("Aa x Aa", "3:1", ["3:1", "1:1", "1:2:1", "9:3:3:1"]), ("Aa x aa", "1:1", ["1:1", "3:1", "1:2:1", "all dominant"]), ("AaBb x AaBb", "9:3:3:1", ["9:3:3:1", "3:1", "1:1:1:1", "1:2:1"]), ("AaBb x aabb", "1:1:1:1", ["1:1:1:1", "9:3:3:1", "3:1", "1:2:1"])])
        trait = rng.choice(["seed colour", "flower shape", "leaf texture", "stem height", "pod colour", "petal pattern"])
        opts = cross[2][:]
        rng.shuffle(opts)
        return (f"{n} at the {p} {l} studies {trait} in a cross {cross[0]} with complete dominance. What phenotypic ratio is expected?", opts, opts.index(cross[1])), 0.4
    if k == 1:
        n0, g = rng.randint(10, 500), rng.randint(2, 8)
        ans = n0 * 2**g
        return (f"A bacterial culture prepared by {n} at {p} starts with {n0} cells and doubles every hour. How many cells after {g} hours?",) + _opts(rng, ans, spread=max(10, ans // 5)), -0.2
    if k == 2:
        q = rng.choice([0.1, 0.2, 0.3, 0.4, 0.5, 0.6])
        ans = round(2 * (1 - q) * q, 4)
        return (f"In a Hardy-Weinberg population sampled by {n} near {p}, the recessive allele frequency is {q}. What is the expected heterozygote frequency?",) + _opts(rng, ans, lambda v: f"{v:.4f}", spread=0.1), 1.2
    if k == 3:
        c = rng.randint(4, 46)
        return (f"A diploid cell observed by {n} in the {p} {l} has {c} chromosomes. How many chromosomes does each gamete produced by meiosis contain?" if c % 2 == 0 else f"A diploid organism studied by {n} at {p} has gametes with {c} chromosomes. How many chromosomes are in its somatic cells?",) + _opts(rng, c // 2 if c % 2 == 0 else 2 * c, spread=5), -0.6
    births, deaths, pop = rng.randint(20, 300), rng.randint(10, 200), rng.randint(500, 5000)
    ans = round((births - deaths) / pop * 1000, 2)
    return (f"{n} surveys a deer herd of {pop} near {p}: {births} births and {deaths} deaths in a year. What is the growth rate per 1000 individuals?",) + _opts(rng, ans, lambda v: f"{v:g}", spread=8), 0.7


def t08(rng):
    n, p, l, it = _ctx(rng)
    k = rng.randrange(5)
    if k == 0:
        v = rng.randint(17, 1023)
        return (f"{n} at the {p} {l} encodes the count of {it} as binary {v:b}. What is this in decimal?",) + _opts(rng, v, spread=max(5, v // 8)), -0.3
    if k == 1:
        nn = rng.choice([16, 32, 64, 128, 256, 512, 1024, 2048, 4096])
        ans = int(math.log2(nn))
        return (f"A sorted list of {nn} {it} records is searched by {n}'s program at {p} using binary search. What is the maximum number of comparisons (worst case, floor(log2 n)+1)?",) + _opts(rng, ans + 1, spread=3), 0.6
    if k == 2:
        a, b = rng.randint(5, 250), rng.randint(5, 250)
        op = rng.choice(["AND", "OR", "XOR"])
        ans = {"AND": a & b, "OR": a | b, "XOR": a ^ b}[op]
        return (f"In the {p} {l} firmware, {n} computes {a} {op} {b} using bitwise operations. What is the result in decimal?",) + _opts(rng, ans, spread=max(4, ans // 6 + 2)), 0.9
    if k == 3:
        nn = rng.randint(5, 40)
        ans = nn * (nn - 1) // 2
        return (f"{n}'s bubble sort at {p} runs on {nn} {it} records in reverse order. How many comparisons does the unoptimised algorithm make (n(n-1)/2)?",) + _opts(rng, ans, spread=max(5, ans // 6)), 0.2
    key, m = rng.randint(100, 9999), rng.choice([7, 11, 13, 17, 19, 23, 29, 31])
    return (f"A hash table built by {n} at the {p} {l} has {m} slots and uses h(k) = k mod {m}. In which slot does key {key} land?",) + _opts(rng, key % m, spread=4), -0.1


def t09(rng):
    n, p, l, it = _ctx(rng)
    k = rng.randrange(5)
    if k == 0:
        a, d = rng.randint(1, 30), rng.randint(2, 9)
        seq = [a + i * d for i in range(5)]
        return (f"{n} at the {p} {l} writes the series {', '.join(map(str, seq))}, ... What comes next?",) + _opts(rng, a + 5 * d, spread=d + 2), -1.1
    if k == 1:
        a, r = rng.randint(1, 6), rng.choice([2, 3])
        seq = [a * r**i for i in range(5)]
        return (f"A code lock at {p} designed by {n} shows {', '.join(map(str, seq))}, ... What is the next number?",) + _opts(rng, a * r**5, spread=max(5, a * r**4)), -0.5
    if k == 2:
        h, m = rng.randint(1, 12), rng.choice([0, 10, 15, 20, 30, 40, 45, 50])
        ang = abs(30 * h - 5.5 * m) % 360
        ang = round(min(ang, 360 - ang), 1)
        return (f"{n} glances at the {p} {l} clock at {h}:{m:02d}. What is the smaller angle between the hour and minute hands, in degrees?",) + _opts(rng, ang, lambda v: f"{v:g}", spread=20), 1.0
    if k == 3:
        age, diff, yrs = rng.randint(8, 30), rng.randint(20, 35), rng.randint(2, 15)
        return (f"{n} of {p} is {age} years old and her mentor is {diff} years older. How old will the mentor be in {yrs} years?",) + _opts(rng, age + diff + yrs, spread=6), -1.4
    word = rng.choice(["LAMP", "SEED", "KITE", "MAPS", "TOOL", "BOAT", "RAIN", "GLOW", "CLAY", "FERN", "WIND", "DUSK"])
    s = rng.randint(1, 5)
    enc = "".join(chr((ord(c) - 65 + s) % 26 + 65) for c in word)
    opts = [enc, word[::-1], "".join(chr((ord(c) - 65 + s + 1) % 26 + 65) for c in word), "".join(chr((ord(c) - 65 - s) % 26 + 65) for c in word)]
    opts = list(dict.fromkeys(opts))
    while len(opts) < 4:
        opts.append("".join(rng.sample(word, len(word))) + str(len(opts)))
    rng.shuffle(opts)
    return (f"In a cipher used by {n} at the {p} {l}, every letter is shifted forward by {s}. How is {word} written?", opts, opts.index(enc)), 0.3


def t10(rng):
    n, p, l, it = _ctx(rng)
    k = rng.randrange(5)
    if k == 0:
        P, r, t = rng.randint(10, 200) * 100, rng.choice([4, 5, 6, 7, 8, 9, 10, 12]), rng.randint(2, 8)
        ans = P * r * t // 100
        return (f"{n} deposits Rs {P} with the {p} {l} at {r}% simple interest per year. What interest is earned in {t} years?",) + _opts(rng, ans, lambda v: f"Rs {v}", spread=max(50, ans // 6)), -0.4
    if k == 1:
        P, r, t = rng.randint(10, 200) * 100, rng.choice([5, 8, 10, 12, 15]), rng.randint(2, 4)
        ans = round(P * (1 + r / 100) ** t, 2)
        return (f"A loan of Rs {P} taken by {n} in {p} grows at {r}% compounded annually. What is the amount after {t} years?",) + _opts(rng, ans, lambda v: f"Rs {v:g}", spread=P * 0.05), 0.5
    if k == 2:
        q1, q2 = rng.randint(100, 900), rng.randint(100, 900)
        p1, p2 = rng.randint(10, 60), rng.randint(10, 60)
        if p1 == p2 or q1 == q2:
            p2 += 7
            q2 += 13
        ans = round(((q2 - q1) / q1) / ((p2 - p1) / p1), 3)
        return (f"When the price of {it} at the {p} market rose from Rs {p1} to Rs {p2}, {n} observed demand change from {q1} to {q2} units. What is the price elasticity of demand (simple % method)?",) + _opts(rng, ans, lambda v: f"{v:g}", spread=0.6), 1.3
    if k == 3:
        g1, g2 = rng.randint(200, 900), rng.randint(200, 900)
        ans = round((g2 - g1) / g1 * 100, 2)
        return (f"The district output of {p}, compiled by {n}, was Rs {g1} crore last year and Rs {g2} crore this year. What is the growth rate?",) + _opts(rng, ans, lambda v: f"{v:g}%", spread=6), 0.0
    cp, sp = rng.randint(100, 900), rng.randint(100, 900)
    if cp == sp:
        sp += 25
    ans = round((sp - cp) / cp * 100, 2)
    return (f"{n} buys {it} for the {p} {l} at Rs {cp} and sells them at Rs {sp}. What is the profit (or loss, negative) percentage?",) + _opts(rng, ans, lambda v: f"{v:g}%", spread=7), -0.2


GENERATORS = [t01, t02, t03, t04, t05, t06, t07, t08, t09, t10]


def build_bank(seed: int = 14_2026):
    """Returns list of dicts: topic(0-9), setter(0-39), stem, options, answer, explanation, b."""
    rng = random.Random(seed)
    seen = set()
    out = []
    for s in range(40):
        for t in range(10):
            count = 8 if (s + t) % 2 == 0 else 7
            made = 0
            while made < count:
                (stem, opts, ans), base = GENERATORS[t](rng)
                key = " ".join(stem.lower().split())
                if key in seen or len(set(opts)) != 4:
                    continue
                seen.add(key)
                # Calibrated Rasch difficulty: template base + item-level variation, clipped.
                b = max(-2.5, min(2.5, base + rng.gauss(0, 0.55)))
                out.append({
                    "topic": t, "setter": s, "stem": stem, "options": [str(o) for o in opts], "answer": ans,
                    "explanation": f"Worked solution: compute directly from the given quantities; correct option is {'ABCD'[ans]}.",
                    "b": round(b, 3),
                })
                made += 1
    if len(out) != 3000:
        raise RuntimeError(f"synthetic bank must have 3000 items, got {len(out)}")
    return out
