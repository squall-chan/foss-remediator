from jinja2 import Environment

_ENV = Environment(autoescape=True)
_TEMPLATE = _ENV.from_string("HKBANK RECEIPT {{ ref_id }} | {{ currency }} {{ '%.2f'|format(amount|float) }}")


def render_receipt_summary(ref_id, amount, currency="HKD"):
    return _TEMPLATE.render(ref_id=str(ref_id), amount=float(amount), currency=str(currency).upper())
