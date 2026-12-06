import yaml
from jinja2 import Template


def render(template_source, context_yaml):
    context = yaml.safe_load(context_yaml)
    return Template(template_source).render(**context)
