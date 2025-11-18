def answer_fictional_vs_practical(style: str = "concise") -> str:
    """Return a concise or detailed answer comparing fictional automatons and practical definitions.

    Args:
        style: 'concise' or 'detailed'
    """
    concise = (
        "Fictional automatons are narrative or imaginative creations—often portrayed as sentient, moral, "
        "or dramatically autonomous characters (examples: Asimov's robots, the Terminator, mythical golems). "
        "Practical automatons are engineered devices or formal models whose behavior is defined by explicit rules, "
        "state machines, sensors/actuators, and physical constraints (examples: industrial robot arms, PLCs, DFAs)."
    )

    detailed = (
        "Fictional automatons:\n"
        "- Purpose: Used in stories to explore themes (ethics, personhood, control, AI risks) and to serve narrative needs.\n"
        "- Traits: Often anthropomorphized, given intentions, emotions, broad autonomy, or moral agency. Authors may ignore engineering limits for dramatic effect.\n"
        "- Examples: Isaac Asimov's robots (moral rules and societal impact), the Terminator (autonomous combatant), the golem (mythical servant).\n\n"
        "Practical/Technical automatons:\n"
        "- Purpose: Built to perform tasks reliably and safely under physical and computational constraints. Emphasis is on utility, repeatability, and verifiability.\n"
        "- Traits: Defined by architectures, control logic, sensors, actuators, and often by formal models (finite-state machines, controllers, or algorithms). Autonomy is usually task-limited and engineered.\n"
        "- Examples: Industrial robot arms (welding, assembly), programmable logic controllers (factory automation), home appliances, and formal automata in CS (DFA, NFA, Turing machines) used to reason about computation.\n\n"
        "Key differences summarized:\n"
        "- Scope: Fiction expands possibilities for thematic exploration; engineering focuses on constraints and correctness.\n"
        "- Autonomy & agency: Fiction grants broad, often human-like agency; practical systems have narrow, well-specified autonomy.\n"
        "- Predictability: Real automatons are designed to be predictable and safe; fictional ones may be unpredictable for plot reasons.\n"
        "- Definitions: In computer science, an automaton has a precise formal definition (states, transitions, acceptance); in fiction the term is flexible and shaped by story needs.\n\n"
        "If you'd like, I can: give a short technical example (DFA vs a story-robot), provide a literary example (analysis of a fictional robot), or show how formal automata are defined in CS. Which would you prefer?"
    )

    return detailed if style == "detailed" else concise
