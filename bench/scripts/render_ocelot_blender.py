"""Ocelot • procedural 15 second Cycles hero for Blender 5.3.1.

Blender script arguments follow --, for example --frames 22,60,97,138,178,228.
The layout, mesh profiles, projection and timeline are also usable in CPython.
All distances are in Blender units. Screen coordinates start at the top left.
"""
from __future__ import annotations

import argparse
import math
import os
import sys
from dataclasses import dataclass
from functools import lru_cache
from math import cos, sin, pi, radians

try:
    import bpy
except ImportError:
    bpy = None

WIDTH, HEIGHT, FPS, TOTAL_FRAMES = 860, 280, 18, 270
LENS, SENSOR_WIDTH = 60.0, 36.0
FOCAL_PX = WIDTH * LENS / SENSOR_WIDTH
DISTANCE = FOCAL_PX / 32.0
PITCH = radians(17)
C, S = cos(PITCH), sin(PITCH)
TARGET_Z = 2.6
CAMERA = (0., -DISTANCE * C, TARGET_Z + DISTANCE * S)
FACE_ANGLE = radians(90 - 26)
NODE_X, DOCK_X = 8.64, 3.68
ROWS = ((1.16, 3.99), (0., 2.60), (-1.16, 1.26))  # (Y, Z), rear to front
COLUMN_STEP = 1.82
SIGNS = {"A": -1, "B": 1}
DIFFS = {2: "+A1", 7: "+B1", 9: "+A2"}
FLIGHTS = {2: (148, 176), 9: (158, 188), 7: (160, 192)}
CHEVRONS = (-1.96, -.98, 0., .98, 1.96)
BACKGROUND = "#0f172a"
FONT = "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"
DEFAULT_DIR = "/tmp/wh3_blender/ocelot/frames_full"
Vec = tuple[float, float, float]
Bounds = tuple[float, float, float, float]


def camera_depth(p: Vec) -> float:
    return DISTANCE + C * p[1] - S * (p[2] - TARGET_Z)


def project_world_to_px(x, y, z, width=WIDTH, height=HEIGHT):
    """Pinhole projection for the horizontal sensor, square pixels, no shift."""
    k = width * LENS / SENSOR_WIDTH / camera_depth((x, y, z))
    return width * .5 + k * x, height * .5 - k * (S * y + C * (z - TARGET_Z))


def at_depth(px, py, depth) -> Vec:
    """Intersection of a viewing ray with a plane perpendicular to the lens."""
    up = (HEIGHT * .5 - py) * depth / FOCAL_PX
    return ((px - WIDTH * .5) * depth / FOCAL_PX,
            (depth - DISTANCE) * C + up * S,
            TARGET_Z - (depth - DISTANCE) * S + up * C)


def transform(v, origin, angle=0., scale=1.) -> Vec:
    x, y, z = v
    c, s = cos(angle), sin(angle)
    return (origin[0] + scale * x, origin[1] + scale * (c*y - s*z),
            origin[2] + scale * (s*y + c*z))


def project_bounds(points) -> Bounds:
    xs, ys = zip(*(project_world_to_px(*v) for v in points))
    return min(xs), max(xs), min(ys), max(ys)


def slot_center(node, slot) -> Vec:
    row, col = divmod(slot - 1, 4)
    return (SIGNS[node] * NODE_X + (col - 1.5) * COLUMN_STEP, *ROWS[row])


def owner(slot):
    return DIFFS[slot][1]


def other(node):
    return "B" if node == "A" else "A"


def smootherstep(t):
    t = min(1., max(0., t))
    return t*t*t * (t * (t*6 - 15) + 10)


def ease(t, start, end):
    return smootherstep((t - start) / (end - start))


def magnetic_settle(t):
    """One 4% compression lobe with a longer, critically damped release.

    Window the exponential to make both derivatives zero at exact rest.
    """
    if t <= .4:
        return 1. + .04 * smootherstep(t / .4)
    u = min(1., (t - .4) / .6)
    return 1. + .04 * (1. + 5*u) * math.exp(-5*u) * (1. - smootherstep(u))


def mix(a, b, t):
    return a + (b - a) * t


def sketch_pose(f):
    if f == TOTAL_FRAMES-1:
        f = 0
    u = ease(f, 78, 116)
    growth = ease(f, 47, 65)
    size = growth * mix(.55, 1., growth) * magnetic_settle((f - 63) / 5)
    size *= 1. - ease(f, 176, 188)
    cushion = magnetic_settle((f - 116) / 5) - 1.
    pos = (DOCK_X * (2*u - 1), 0., 2.71 + .20 * 4*u*(1-u) - 1.4*cushion)
    # One facet per half-trip. A slow quarter-turn keeps the broad faces
    # readable and presents the same silhouette on both docks and mid-wire.
    roll = .5*pi * u
    return pos, size, roll


def get_hud_state(frame):
    """Return only immutable numbers/strings/tuples. No scene or font required."""
    if not 0 <= frame < TOTAL_FRAMES:
        raise ValueError(f"Frame {frame} outside 0..{TOTAL_FRAMES-1}")
    phase = 0 if frame == TOTAL_FRAMES-1 else sum(
        frame >= start for start in (45, 78, 117, 156, 198))
    pos, size, _ = sketch_pose(frame)
    return dict(
        frame=frame, phase=phase,
        status=("3 DIFFS", "SKETCHING", "1 SKETCH SENT", "CANCELLING",
                "SYNCING 3 DIFFS", "100% SYNCED")[phase],
        zone_x=tuple(project_world_to_px(x, 0., TARGET_Z)[0]
                     for x in (-NODE_X, 0., NODE_X)),
        sketch_px=project_world_to_px(*pos) if size > 0. else None,
        show_sketch=54 <= frame < 120,
        show_solver=120 <= frame <= 155,
    )


# The wave and the retractions use the same radial screen distance.
SOLVER_PX = project_world_to_px(DOCK_X, 0., 2.22)


def sweep_radius(f):
    return 29. + 265. * ease(f, 121, 153)


@lru_cache(None)
def crossing(slot):
    center = project_world_to_px(*slot_center("B", slot))
    distance = math.dist(center, SOLVER_PX)
    lo, hi = 121., 153.
    for _ in range(24):
        mid = (lo + hi) * .5
        if sweep_radius(mid) < distance:
            lo = mid
        else:
            hi = mid
    return hi


@dataclass(frozen=True)
class Pose:
    pos: Vec
    size: float
    paint: str


def resident(node, slot, f):
    x, y, z = slot_center(node, slot)
    if slot not in DIFFS:
        drop = 0.
        if node == "B":
            tick = crossing(slot)
            drop = ease(f, tick-3, tick+4) * (1. - ease(f, 188, 197))
        return Pose((x, y, z - .16*drop), 1., "dim" if drop >= .5 else "shared")
    lift = .09 * ease(f, 10, 22) * (1. - ease(f, 22, 34))
    if slot == 7:
        lift += .16 * ease(f, 122, 147) * (1. - ease(f, 188, 197))
    green = {2: 188, 9: 191, 7: 194}[slot] <= f < 266
    return Pose((x, y, z+lift), 1., "green" if green else owner(slot))


def return_arc(x, x0):
    """Join the parabolic launch to a horizontal crest at mid-wire."""
    d = (x0 - x) / (x0 - WIDTH*.5)
    if d <= .5:
        return 122.5 - 12.*d - 4.*d*d
    if d <= 1.:
        # Cubic Hermite with the launch tangent (-16) at the join.
        t = 2*d-1.
        return mix(115.5, 89.5, t*t*(3.-2.*t)) - 8.*t*(1.-t)**2
    return mix(89.5, 113.5, ease(WIDTH*.5 - x, 0., 160.))


def transfer_pose(slot, f):
    """Thread the copies through the gutters without covering seated labels.

    Scale and vertical clearance share the same quintic envelopes. At the
    wire's center the returning block opens up to nearly full size.
    """
    start, end = FLIGHTS[slot]
    u = ease(f, start, end)
    destination = slot_center(other(owner(slot)), slot)
    source = resident("B", 7, start).pos if slot == 7 else sketch_pose(start)[0]
    x0, y0 = project_world_to_px(*source)
    x1, y1 = project_world_to_px(*destination)
    bow = 4*u*(1-u)
    if slot == 7:
        # Emerge just outside the upper-left bevel of the seated original.
        x0 = tile_bounds("B", 7, start)[0] - 1.25
        x = mix(x0, x1, u)
        center = ease(178, start, end)
        x -= (mix(x0, x1, center) - WIDTH*.5) * bow / (4*center*(1-center))
        land = ease(f, 186.5, end)
        y = mix(return_arc(x, x0), y1, land)
        emerge = ease(f, start, 167)
        clear = ease(f, 167, 170)
        over_wire = ease(f, 173, 177.5) * (1. - ease(f, 179, 183.5))
        scale = mix(.08*emerge + .21*clear + .59*over_wire, 1., land)
    elif slot == 2:
        # Skim the upper edge of the first row, then descend into slot 02.
        x = mix(x0, x1, ease(f, 150, end))
        rise = ease(f, 152, 161)
        land = ease(f, 167, end)
        y = mix(mix(y0, 64., rise), y1, land)
        scale = mix(.16*ease(f, start, 155) + .24*rise, 1., land)
    else:
        # Peel off the top-right facet. Thread the 10 px channel between
        # the crown and 05 before opening out above the front-left socket.
        open_out = ease(f, 172.6, 182.6)
        x = mix(x0+12., 588.9, ease(f, start, 169)) + (x1-588.9)*open_out
        apex = y0-15.5
        y = mix(y0-7., apex, ease(f, start, 165))
        y += (173.-apex)*ease(f, 164, 177.5) + (y1-173.)*ease(f, 171, end)
        scale = .135*ease(f, start, 166) + .865*open_out
    depth = mix(camera_depth(source), camera_depth(destination), u)
    return at_depth(x, y, depth - 2.3*bow), scale


def incoming(slot, f):
    start, end = FLIGHTS[slot]
    target = slot_center(other(owner(slot)), slot)
    if f <= start or f >= 269:
        return Pose(target, 0., owner(slot))
    if f >= 261:
        t = ease(f, 261, 269)
        pos = transform((0., 0., -.12*t), target, FACE_ANGLE)
        return Pose(pos, 1. - t, "green")
    pos, scale = transfer_pose(slot, f) if f < end else (target, 1.)
    click = (f - 174) / 4 if slot == 2 else (f - end + 3) / 5
    cushion = magnetic_settle(click) - 1.
    return Pose((pos[0], pos[1], pos[2] - 1.35*cushion),
                scale + cushion, "green" if f >= end else owner(slot))


def tile_pose(node, slot, frame):
    if slot in DIFFS and node != owner(slot):
        return incoming(slot, frame)
    return resident(node, slot, frame)


def trim_color(node, f):
    if 198 <= f < 266:
        return "emerald"
    if node == "A" and 45 <= f < 117:
        return "gold"
    if node == "B" and 117 <= f < 198:
        return "gold"
    return "idle"


def arrow_color(x, f):
    if 198 <= f < 266:
        return "emerald"
    if FLIGHTS[7][0] <= f < 198:
        px = project_world_to_px(*transfer_pose(7, f)[0])[0]
        return "mint" if px <= project_world_to_px(x, 0., 2.)[0] else "violet"
    if 78 <= f < FLIGHTS[7][0] and sketch_pose(f)[0][0] >= x:
        return "gold"
    return "arrow"


def route_trim(slot, f):
    """The ribbon ends at its copy, with a tail that catches up only once."""
    start, end = FLIGHTS[slot]
    if f <= start or f >= end:
        return 0., 0.
    head = (f - start) / (end - start)
    release = {2: 160, 9: 178, 7: 178}[slot]
    return head * ease(f, release, end), head


# Solid profiles. Contours run counterclockwise as viewed from local +Z.
# These vertices are shared verbatim by the bounds check and Mesh.from_pydata.
@dataclass
class Solid:
    vertices: list
    faces: list


def loft(rings):
    n = len(rings[0])
    vertices = [v for ring in rings for v in ring]
    faces = [tuple(reversed(range(n)))]
    for j in range(0, len(vertices)-n, n):
        for i in range(n):
            a, b = j+i, j+(i+1) % n
            faces.append((a, b, b+n, a+n))
    faces.append(tuple(range(len(vertices)-n, len(vertices))))
    return Solid(vertices, faces)


def rect(w, h, cut):
    a, b = w*.5, h*.5
    if cut <= 0:
        return [(-a, -b), (a, -b), (a, b), (-a, b)]
    return [(-a+cut, -b), (a-cut, -b), (a, -b+cut), (a, b-cut),
            (a-cut, b), (-a+cut, b), (-a, b-cut), (-a, -b+cut)]


def prism(outline, thickness):
    return loft([[(x, y, z) for x, y in outline]
                 for z in (-.5*thickness, .5*thickness)])


def block(w, h, thickness, cut=.1, bevel=.03):
    """Single-segment 45 degree chamfers along both perimeter edges."""
    if not bevel:
        return prism(rect(w, h, cut), thickness)
    inset = cut - (2 - math.sqrt(2))*bevel if cut else 0.
    rim, cap = rect(w, h, cut), rect(w-2*bevel, h-2*bevel, inset)
    z = .5*thickness
    return loft([[(x, y, d) for x, y in contour]
                 for d, contour in ((-z, cap), (-z+bevel, rim),
                                    (z-bevel, rim), (z, cap))])


def regular(n, radius, phase=0.):
    return [(radius*cos(phase+2*pi*i/n), radius*sin(phase+2*pi*i/n)) for i in range(n)]


def hollow(outer, inner, h):
    """Hollow polygonal ring with real inside and outside walls."""
    n = len(outer)
    rings = [[(x, y, z) for x, y in r]
             for r, z in ((outer, -h/2), (outer, h/2), (inner, h/2), (inner, -h/2))]
    verts = sum(rings, [])
    faces = []
    for k in range(4):
        for i in range(n):
            a, b = k*n+i, k*n+(i+1) % n
            faces.append((a, b, (b+n) % len(verts), (a+n) % len(verts)))
    return Solid(verts, faces)


def collar(n, outer, inner, h, phase=0.):
    return hollow(regular(n, outer, phase), regular(n, inner, phase), h)


@dataclass
class Part:
    name: str
    solid: Solid
    color: str
    pos: Vec
    pitch: float = 0.

    def points(self):
        return (transform(v, self.pos, self.pitch) for v in self.solid.vertices)


def platform_parts(node):
    """Tier supports, inclined shelves, front fascia and integral docking pad."""
    sign = SIGNS[node]
    x = sign * NODE_X
    yield Part("footprint", block(7.69, 4.03, .035, .34, 0.), "shadow", (x, .145, .035))
    yield Part("plinth", block(7.63, 3.88, .53, .28, .085), "rail", (x, .15, .42))
    yield Part("inlay", block(6.82, .074, .17, .032, .018), "lane", (x, -1.79, .417))
    yield Part("trim", block(6.50, .045, .076, .018, .009), "idle", (x, -1.835, .425))
    for s in (-1, 1):
        yield Part("stud", block(.135, .045, .10, .02, .01), "idle",
                   (x+s*3.52, -1.755, .43))
    for i, (y, z) in enumerate(ROWS):
        front, back = y+.43, 2.14
        top = z+.41
        yield Part(f"step.{i}", block(7.55, back-front, top-.45, .14, .055),
                   "rail", (x, (front+back)/2, (top+.45)/2))
        seat = transform((0., 0., -.37), (x, y, z), FACE_ANGLE)
        yield Part(f"shelf.{i}", block(7.60, 1.535, .27, .15, .055),
                   "titanium", seat, FACE_ANGLE)
        for s in (-1, 1):
            pos = transform((s*3.702, 0., -.21), (x, y, z), FACE_ANGLE)
            yield Part("spine", block(.055, 1.04, .064, .025, .009), "idle", pos, FACE_ANGLE)

    dx, angle = sign * DOCK_X, radians(10)
    n, phase = (6, 0.) if node == "A" else (8, pi/8)
    yield Part("pad shadow", prism(regular(n, 1.26, phase), .034), "shadow", (dx, 0., .037))
    yield Part("foot", prism(regular(n, 1.14, phase), .29), "rail", (dx, 0., .24))
    yield Part("column", prism(regular(n, .88, phase), 1.38), "rail", (dx, 0., .99))
    # Keep the solver support inside the crown's projected width.
    reach = .5 if node == "B" else .72
    yield Part("strut", block(2*reach+.16, 1.28, .52, .14, .06), "rail",
               (dx+sign*reach, .12, 1.56))
    for i in (-1, 0, 1):
        yield Part("vent", block(.50, .045, .063, .014, .008),
                   "lane", (dx, -.82, .88+.16*i))
    pad = (dx, 0., 2.22)
    for name, shape, color, offset in [
        ("crown", prism(regular(n, 1.175, phase), .37), "titanium", -.235),
        ("recess", prism(regular(n, 1.065, phase), .06), "well", -.029),
        ("dock trim", collar(n, 1.09, .968, .067, phase), "idle", .022),
        ("iris", collar(n, .785, .71, .036, phase), "idle", .02),
        ("hub", prism(regular(n, .59, phase), .033), "rail", .018)
    ]:
        yield Part(name, shape, color, transform((0, 0, offset), pad, angle), angle)


def bridge_parts():
    center, angle = (0., 0., 1.94), radians(10)

    def part(name, shape, color, x, y, z):
        return Part(name, shape, color, transform((x, y, z), center, angle), angle)

    yield part("undersill", block(5.86, 2.37, .042, .16, 0.), "shadow", 0., -.055, -.49)
    yield part("deck", block(5.98, 2.28, .39, .15, .05), "rail", 0., 0., -.231)
    yield part("lane", block(5.82, 1.83, .048, .10, .014), "lane", 0., 0., -.019)
    for s in (-1, 1):
        yield part("rail", block(5.89, .247, .22, .082, .055), "rail", 0., s*1.03, .007)
    arrow = prism([(-.255, -.57), (-.05, -.57), (.278, 0.),
                   (-.05, .57), (-.255, .57), (.073, 0.)], .045)
    for x in CHEVRONS:
        yield part("chevron", arrow, "arrow", x, 0., .034)
    diamond = prism([(0., -.59), (.288, 0.), (0., .59), (-.288, 0.)], .045)
    yield part("diamond", diamond, "emerald", 0., 0., .034)


@lru_cache(None)
def tile_shape(diff):
    return block(1.515, 1.03 * (1.14 if diff else 1.), .36, .174, .098)


def socket_parts(node, slot):
    origin = slot_center(node, slot)
    diff = slot in DIFFS
    h = 1.33 if diff else 1.19

    def local(name, shape, color, x, y, z):
        return Part(name, shape, color, transform((x, y, z), origin, FACE_ANGLE), FACE_ANGLE)

    yield local("socket", block(1.692, h, .132, .15, .032), "well", 0, 0, -.189)
    if not diff:
        return
    rim = hollow(rect(1.66, 1.30, .15), rect(1.49, 1.13, .10), .03)
    yield local("rim", rim, "emerald", 0, 0, -.103)
    if owner(slot) == node:
        return
    color = "cyan" if owner(slot) == "A" else "violet"
    for a in (-1, 1):
        for b in (-1, 1):
            yield local("dash", block(.575, .069, .041, .023, .01), color,
                        a*.372, b*.581, -.094)
            yield local("dash", block(.069, .42, .041, .023, .01), color,
                        b*.765, a*.275, -.094)


def tile_bounds(node, slot, frame=228):
    """Exact silhouette extents of the block. Labels fit inside its face."""
    pose = tile_pose(node, slot, frame)
    if pose.size <= 0:
        return None
    return project_bounds(transform(v, pose.pos, FACE_ANGLE, pose.size)
                          for v in tile_shape(slot in DIFFS).vertices)


def stage_bounds():
    parts = {"Node A": platform_parts("A"), "Node B": platform_parts("B"),
             "Optical Bridge": bridge_parts()}
    return {name: project_bounds(v for part in group for v in part.points())
            for name, group in parts.items()}


# Cycles backend. Deliberately leave scene construction out of the import path.
def srgb_hex_to_linear(hex_str):
    rgb = bytes.fromhex(hex_str.removeprefix("#"))
    if len(rgb) != 3:
        raise ValueError(f"Expected a six-digit sRGB color: {hex_str}")

    def decode(c):
        return c/12.92 if c <= .04045 else ((c+.055)/1.055)**2.4

    return tuple(decode(b/255.) for b in rgb) + (1.,)


FLAT = {
    "shadow": "#090e1a", "well": "#0b1220", "lane": "#0d1424",
    "idle": "#334155", "arrow": "#273549", "number": "#b4c6dc",
    "faint": "#334460", "white": "#ffffff", "cyan": "#38bdf8",
    "violet": "#e879f9", "gold": "#fbbf24", "lemon": "#fde047",
    "mint": "#34d399", "emerald": "#10b981",
    "pale_gold": "#fef08a", "amber": "#f59e0b",
}
FACETS = {
    "rail": ("#263348", "#1b263b", "#131c2e", "#0d1424"),
    "titanium": ("#334155", "#263348", "#1b263b", "#131c2e"),
    "shared": ("#536d91", "#3b5273", "#263852"),
    "dim": ("#1a2538", "#131b2b", "#0e1522"),
    "A": ("#7dd3fc", "#0ea5e9", "#0369a1"),
    "B": ("#f0abfc", "#d946ef", "#86198f"),
    "green": ("#6ee7b7", "#10b981", "#047857"),
    "crystal": ("#fef9c3", "#fde047", "#f59e0b", "#b45309"),
}


def emission_graph(name, front):
    mat = bpy.data.materials.new(name)
    if mat.node_tree is None:
        mat.use_nodes = True
    tree = mat.node_tree
    tree.nodes.clear()
    out = tree.nodes.new("ShaderNodeOutputMaterial")
    emit = tree.nodes.new("ShaderNodeEmission")
    emit.inputs["Color"].default_value = srgb_hex_to_linear(front)
    emit.inputs["Strength"].default_value = 1.
    tree.links.new(emit.outputs["Emission"], out.inputs["Surface"])
    return mat, emit


def make_flat_3d_mat(name, top_hex, front_hex, side_hex, dark_hex=None):
    """World-space hard switches. No lighting, interpolation or texture ramps."""
    mat, emit = emission_graph(name, front_hex)
    nodes, links = mat.node_tree.nodes, mat.node_tree.links
    geo = nodes.new("ShaderNodeNewGeometry")
    axis = nodes.new("ShaderNodeSeparateXYZ")
    links.new(geo.outputs["True Normal"], axis.inputs[0])

    def choose(coord, threshold, high, low, op="GREATER_THAN"):
        test = nodes.new("ShaderNodeMath")
        test.operation = op
        links.new(axis.outputs[coord], test.inputs[0])
        test.inputs[1].default_value = threshold
        switch = nodes.new("ShaderNodeMix")
        switch.data_type = "RGBA"
        factor = next(s for s in switch.inputs if s.name == "Factor" and s.type == "VALUE")
        links.new(test.outputs[0], factor)
        for key, val in (("A", low), ("B", high)):
            socket = next(s for s in switch.inputs if s.name == key and s.type == "RGBA")
            if isinstance(val, str):
                socket.default_value = srgb_hex_to_linear(val)
            else:
                links.new(val, socket)
        return next(s for s in switch.outputs if s.name == "Result" and s.type == "RGBA")

    if name == "crystal":
        # Four flat tones across the visible octagon. Inclined tip normals
        # drop into a deeper gold than the adjacent long facets.
        lower = choose("Z", -.48, side_hex, dark_hex)
        upper = choose("Z", .49, front_hex, lower)
        links.new(choose("Z", .84, top_hex, upper), emit.inputs["Color"])
        return mat
    base = choose("Y", .35, dark_hex, side_hex) if dark_hex else side_hex
    face = choose("Y", -.35, front_hex, base, "LESS_THAN")
    underside = choose("Z", -.58, dark_hex or side_hex, face, "LESS_THAN")
    links.new(choose("Z", .58, top_hex, underside), emit.inputs["Color"])
    return mat


def setup_scene(width, height, samples):
    # A fresh, unlinked stage prevents startup objects, lights or compositor
    # settings from leaking into the shot. Do not modify any existing data.
    scene = bpy.data.scenes.new("Ocelot")
    bpy.context.window.scene = scene
    scene.render.engine = "CYCLES"
    scene.cycles.device = "GPU"
    prefs = bpy.context.preferences.addons["cycles"].preferences
    prefs.compute_device_type = "OPTIX"
    prefs.get_devices()
    for d in prefs.devices:
        d.use = (d.type == "OPTIX")
    if not any(d.use and d.type == "OPTIX" for d in prefs.devices):
        raise RuntimeError("No visible OptiX GPU. Check CUDA_VISIBLE_DEVICES.")

    cycles = scene.cycles
    cycles.samples = samples
    cycles.seed = 0
    cycles.use_animated_seed = False
    cycles.use_adaptive_sampling = False
    cycles.use_denoising = False
    cycles.max_bounces = 1
    cycles.diffuse_bounces = 0
    cycles.glossy_bounces = 0
    cycles.transmission_bounces = 0
    cycles.transparent_max_bounces = 4
    cycles.pixel_filter_type = "BLACKMAN_HARRIS"
    cycles.filter_width = 1.15
    render = scene.render
    render.resolution_x, render.resolution_y = width, height
    render.resolution_percentage = 100
    render.pixel_aspect_x = render.pixel_aspect_y = 1.
    render.fps, render.fps_base = FPS, 1.
    scene.frame_start, scene.frame_end = 0, TOTAL_FRAMES-1
    render.use_motion_blur = False
    render.use_persistent_data = True
    render.film_transparent = False
    render.dither_intensity = 0.
    render.image_settings.file_format = "PNG"
    render.image_settings.color_mode = "RGB"
    render.image_settings.color_depth = "8"
    render.image_settings.compression = 15
    scene.view_settings.view_transform = "Standard"
    scene.view_settings.look = "None"
    scene.view_settings.exposure = 0.
    scene.view_settings.gamma = 1.
    world = bpy.data.worlds.new("Midnight")
    scene.world = world
    if world.node_tree is None:
        world.use_nodes = True
    graph = world.node_tree
    graph.nodes.clear()
    bg = graph.nodes.new("ShaderNodeBackground")
    bg.inputs["Color"].default_value = srgb_hex_to_linear(BACKGROUND)
    bg.inputs["Strength"].default_value = 1.
    graph.links.new(bg.outputs["Background"],
                    graph.nodes.new("ShaderNodeOutputWorld").inputs["Surface"])

    data = bpy.data.cameras.new("60mm")
    data.type, data.lens = "PERSP", LENS
    data.sensor_fit, data.sensor_width = "HORIZONTAL", SENSOR_WIDTH
    data.dof.use_dof = False
    camera = bpy.data.objects.new("Hero", data)
    scene.collection.objects.link(camera)
    camera.location = CAMERA
    camera.rotation_euler = (pi/2 - PITCH, 0., 0.)
    scene.camera = camera
    return scene


def crystal_parts():
    """Two octagonal shoulders and true point tips, with no internal caps."""
    def section(x, radius):
        return [(x, y, z) for y, z in regular(8, radius, -PITCH)]

    body = loft([section(-.36, .38), section(.36, .38)])
    body.vertices.extend([(-.72, 0., 0.), (.72, 0., 0.)])
    body.faces = body.faces[1:-1]
    for i in range(8):
        j = (i+1) % 8
        body.faces.extend([(16, j, i), (17, i+8, j+8)])
    yield "body", body, "crystal"
    yield "equator", loft([section(-.045, .409), section(.045, .409)]), "pale_gold"


def terrace_point(px, py):
    """Intersect a viewing ray with each tilted terrace, joining in the gutters.

    In local face coordinates shared faces end at .18, glyphs at .201.
    During the crossing the lifted +B1 face is above .22. This leaves a
    continuous layer for the wave between them, even at the plus sign.
    """
    ny, nz = -sin(FACE_ANGLE), cos(FACE_ANGLE)
    up = (HEIGHT*.5-py)/FOCAL_PX
    slope = ny*(C + up*S) + nz*(-S + up*C)
    depths = [(ny*(y-CAMERA[1]) + nz*(z-CAMERA[2]) + .207) / slope
              for y, z in ROWS]
    depth = mix(depths[0], depths[1], ease(py, 110., 115.))
    depth = mix(depth, depths[2], ease(py, 162., 170.))
    return at_depth(px, py, depth)


WAVE_STEPS = 96


def wave_vertices(f):
    """A common edge joins the wider amber wake to the pale leading edge."""
    cx, cy = SOLVER_PX
    r = sweep_radius(f)
    width = ease(f, 120, 125) * (1. - ease(f, 148, 154))
    radii = (r-4.4*width, r-1.1*width, r+1.1*width)
    # Clip against the expanding centerline so thickening the wake never
    # pulls the endpoints back toward the solver.
    span = math.acos(28./r)
    lo = -min(span, math.asin(min(1., (cy-64.) / radii[-1])))
    hi = min(span, math.asin(min(1., (224.-cy) / radii[-1])))
    for i in range(WAVE_STEPS+1):
        a = mix(lo, hi, i/WAVE_STEPS)
        for radius in radii:
            yield terrace_point(cx+radius*cos(a), cy+radius*sin(a))


def gather_path(row, u):
    """Monotone quadratics from the three outer row bevels to the gem core."""
    right = tile_bounds("A", 4*(row+1), 60)
    x0, y0 = right[1]-3., (right[2]+right[3])*.5
    core = sketch_pose(60)[0]
    x1, y1 = project_world_to_px(*core)
    # Turn below the tracked pill before approaching the crystal.
    cx, cy = x0+12., mix(y0, y1, .86)

    def quadratic(a, b, c):
        return (1-u)**2*a + 2*u*(1-u)*b + u*u*c

    depth = mix(DISTANCE-1.6, camera_depth(core), ease(u, .5, 1.))
    return at_depth(quadratic(x0, cx, x1), quadratic(y0, cy, y1), depth)


def route_point(slot, t):
    """Tuck the guide under the copy and anchor the return at the slot lip."""
    pos, _ = transfer_pose(slot, mix(*FLIGHTS[slot], t))
    x, y = project_world_to_px(*pos)
    if slot == 7:
        x += 2.5 * (1. - ease(t, 0., .16))
    depth = camera_depth(pos) + .45*4*t*(1-t) + .15
    return at_depth(x, y, depth)


class Stage:
    """Own all mutable Blender handles. Every update supports random access."""

    def __init__(self, scene):
        self.scene = scene
        self.materials = {key: emission_graph(key, rgb)[0] for key, rgb in FLAT.items()}
        self.materials.update({key: make_flat_3d_mat(key, *rgb) for key, rgb in FACETS.items()})
        self.font = bpy.data.fonts.load(FONT, check_existing=True)
        self.trims, self.arrows, self.tiles, self.marks = [], [], {}, []
        for node in SIGNS:
            for p in platform_parts(node):
                obj = self.part(node, p)
                if p.name in ("trim", "dock trim", "iris", "spine"):
                    self.trims.append((node, p.name, obj))
            for slot in range(1, 13):
                self.build_tile(node, slot)
        self.fit_labels()
        for p in bridge_parts():
            obj = self.part("wire", p)
            if p.name == "chevron":
                obj.rotation_mode = "ZYX"  # Reverse in the inclined lane plane.
                self.arrows.append((p.pos[0], obj))
            elif p.name == "diamond":
                self.diamond = obj

        self.sketch = self.link("Sketch", None)
        for name, shape, color in crystal_parts():
            self.mesh("Sketch."+name, shape, color).parent = self.sketch
        self.gather = [self.guide(f"gather.{i}", [gather_path(i, j/64) for j in range(65)],
                                  "gold", .037) for i in range(3)]
        self.routes = {}
        for slot in FLIGHTS:
            points = [route_point(slot, j/96) for j in range(97)]
            self.routes[slot] = self.guide("route."+DIFFS[slot], points,
                                           "violet" if slot == 7 else "gold", .037)
            if slot == 9:
                self.cyan_tip = self.guide("route.+A2.tip", points, "cyan", .037)
        faces = [(i, i+3, i+4, i+1) for j in range(0, WAVE_STEPS*3, 3)
                 for i in (j, j+1)]
        self.wave = self.mesh("subtraction", Solid(list(wave_vertices(121)), faces), "amber")
        self.wave.data.materials.append(self.materials["pale_gold"])
        for poly in self.wave.data.polygons:
            poly.material_index = poly.index % 2

    def link(self, name, data):
        obj = bpy.data.objects.new(name, data)
        self.scene.collection.objects.link(obj)
        return obj

    def mesh(self, name, solid, color):
        data = bpy.data.meshes.new(name)
        data.from_pydata(solid.vertices, [], solid.faces)
        data.update()
        for poly in data.polygons:
            poly.use_smooth = False
        data.materials.append(self.materials[color])
        return self.link(name, data)

    def part(self, prefix, p):
        obj = self.mesh(prefix+"."+p.name, p.solid, p.color)
        obj.location = p.pos
        obj.rotation_euler.x = p.pitch
        return obj

    def build_tile(self, node, slot):
        name = f"{node}.{slot:02d}"
        diff = slot in DIFFS
        for part in socket_parts(node, slot):
            obj = self.part(name, part)
            if part.name in ("rim", "dash"):
                self.marks.append((node, slot, part.name, obj))
        body = self.mesh(name, tile_shape(diff), "shared")
        body.rotation_euler.x = FACE_ANGLE
        text = bpy.data.curves.new(name+".glyphs", "FONT")
        text.body = DIFFS.get(slot, f"{slot:02d}")
        text.font = self.font
        text.align_x, text.align_y = "CENTER", "CENTER"
        text.extrude = .009
        text.resolution_u = 6
        text.materials.append(self.materials["white" if diff else "number"])
        label = self.link(name+".label", text)
        label.parent = body
        self.tiles[node, slot] = (body, label)

    def fit_labels(self):
        # Fit actual glyph outlines, including the plus sign and varying bearings.
        bpy.context.view_layer.update()
        graph = bpy.context.evaluated_depsgraph_get()
        for (_, slot), (_, label) in self.tiles.items():
            bounds = label.evaluated_get(graph).bound_box
            left, right = min(v[0] for v in bounds), max(v[0] for v in bounds)
            bottom, top = min(v[1] for v in bounds), max(v[1] for v in bounds)
            max_w, max_h = (1.144, .437) if slot in DIFFS else (.693, .365)
            scale = min(max_w/(right-left), max_h/(top-bottom))
            label.scale = (scale, scale, 1.)
            label.location = (-.5*scale*(left+right), -.5*scale*(top+bottom), .192)

    def guide(self, name, points, color, radius):
        data = bpy.data.curves.new(name, "CURVE")
        data.dimensions = "3D"
        data.bevel_depth, data.bevel_resolution = radius, 2
        data.use_fill_caps = True
        data.bevel_factor_mapping_start = data.bevel_factor_mapping_end = "RESOLUTION"
        line = data.splines.new("POLY")
        line.points.add(len(points)-1)
        for p, xyz in zip(line.points, points):
            p.co = (*xyz, 1.)
        data.materials.append(self.materials[color])
        return self.link(name, data)

    def paint(self, obj, key):
        mat = self.materials[key]
        if obj.data.materials[0] != mat:
            obj.data.materials[0] = mat

    @staticmethod
    def trim(obj, start, end):
        obj.hide_render = end <= start + .0001
        obj.data.bevel_factor_start = 0.
        obj.data.bevel_factor_end = end
        obj.data.bevel_factor_start = start

    def update_scene(self, f):
        if f == TOTAL_FRAMES-1:
            f = 0
        for (node, slot), (body, text) in self.tiles.items():
            pose = tile_pose(node, slot, f)
            body.location = pose.pos
            body.scale = (max(.0001, pose.size),) * 3
            body.hide_render = text.hide_render = pose.size < .001
            self.paint(body, pose.paint)
            if slot not in DIFFS:
                self.paint(text, "faint" if pose.paint == "dim" else "number")

        for node, slot, kind, obj in self.marks:
            arrived = tile_pose(node, slot, f).paint == "green" and f < 265
            obj.hide_render = arrived if kind == "dash" else not arrived
        for node, kind, obj in self.trims:
            shade = trim_color(node, f)
            if kind == "iris" and node == "B" and shade == "gold":
                shade = "lemon"
            self.paint(obj, shade)
        synced = 198 <= f < 266
        self.diamond.hide_render = not synced
        for x, obj in self.arrows:
            obj.hide_render = synced and x == 0.
            self.paint(obj, arrow_color(x, f))
            left = (x < 0.) if synced else FLIGHTS[7][0] <= f < 198
            obj.rotation_euler.z = pi if left else 0.

        pos, size, roll = sketch_pose(f)
        self.sketch.location, self.sketch.rotation_euler.x = pos, roll
        self.sketch.scale = (max(size, .0001),)*3
        for obj in self.sketch.children:
            obj.hide_render = size < .001
        for guide in self.gather:
            self.trim(guide, ease(f, 63, 76), ease(f, 46, 60))
        for slot, obj in self.routes.items():
            start, end = route_trim(slot, f)
            if slot == 9:
                split = mix(start, end, .45)
                self.trim(obj, start, split)
                self.trim(self.cyan_tip, split, end)
                continue
            self.trim(obj, start, end)
            change = 182 if slot == 7 else FLIGHTS[slot][1]-9
            self.paint(obj, "mint" if change <= f < FLIGHTS[slot][1]
                       else ("violet" if slot == 7 else "gold"))
        active = 121 <= f < 154
        if active or not self.wave.hide_render:
            for v, pos in zip(self.wave.data.vertices, wave_vertices(f if active else 121)):
                v.co = pos
            self.wave.data.update()
        self.wave.hide_render = not active
        bpy.context.view_layer.update()


def parse_frames(value):
    try:
        frames = [int(item.strip()) for item in value.split(",")]
    except ValueError as exc:
        raise argparse.ArgumentTypeError("Use comma-separated integer frame numbers") from exc
    if any(f < 0 or f >= TOTAL_FRAMES for f in frames):
        raise argparse.ArgumentTypeError(f"Frames must be in 0..{TOTAL_FRAMES-1}")
    return list(dict.fromkeys(frames))


def main(argv=None):
    if argv is None:
        argv = sys.argv[sys.argv.index("--")+1:] if "--" in sys.argv else sys.argv[1:]
        if bpy is not None and "--" not in sys.argv:
            argv = []  # Host flags such as -b and -P belong to Blender.
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", default=DEFAULT_DIR)
    parser.add_argument("--start", "--start-frame", type=int, default=0)
    parser.add_argument("--end", "--end-frame", type=int, default=TOTAL_FRAMES-1)
    parser.add_argument("--frames", type=parse_frames)
    parser.add_argument("--samples", type=int, default=24)
    parser.add_argument("--width", type=int, default=WIDTH)
    parser.add_argument("--height", type=int, default=HEIGHT)
    args = parser.parse_args(argv)
    if args.frames is None and not 0 <= args.start <= args.end < TOTAL_FRAMES:
        parser.error(f"Expected 0 <= start <= end < {TOTAL_FRAMES}")
    if min(args.width, args.height, args.samples) <= 0:
        parser.error("Samples and dimensions must be positive")
    if bpy is None:
        parser.error("Run this renderer in Blender 5.3.1")
    frames = args.frames or range(args.start, args.end+1)
    output_dir = os.path.abspath(args.output_dir)
    os.makedirs(output_dir, exist_ok=True)
    scene = setup_scene(args.width, args.height, args.samples)
    stage = Stage(scene)
    for f in frames:
        stage.update_scene(f)
        scene.render.filepath = os.path.join(output_dir, f"frame_{f:04d}.png")
        print(f"Ocelot {f:04d}  {scene.render.filepath}", flush=True)
        result = bpy.ops.render.render(write_still=True)
        if "FINISHED" not in result:
            raise RuntimeError(f"Render failed for frame {f}: {result}")


if __name__ == "__main__":
    main()
