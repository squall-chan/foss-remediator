import mistune


def render_fx_disclosure(raw_markdown):
    if not isinstance(raw_markdown, str) or not raw_markdown.strip():
        raise ValueError("raw_markdown must be a non-empty string")
    renderer = mistune.Renderer(escape=True)
    parser = mistune.Markdown(renderer=renderer)
    return parser(raw_markdown).strip()
