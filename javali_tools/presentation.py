"""Shared terminal presentation helpers for all Javali tools."""

from __future__ import annotations

from typing import Any

from rich import box
from rich.console import Console, Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text


console = Console()


def safe(value: Any) -> Text:
    """Convert arbitrary data to text without interpreting Rich markup."""
    return Text(str(value))


def table(title: str, *columns: str, expand: bool = True) -> Table:
    """Create a consistently styled table."""
    result = Table(
        title=title,
        box=box.ROUNDED,
        header_style="bold bright_cyan",
        title_style="bold bright_white",
        border_style="bright_blue",
        show_lines=False,
        expand=expand,
        padding=(0, 1),
    )
    for column in columns:
        result.add_column(column, overflow="fold")
    return result


def panel(title: str, renderable: Any, *, subtitle: str | None = None) -> Panel:
    """Wrap a renderable in the toolkit's standard panel style."""
    return Panel(
        renderable,
        title=f"[bold bright_cyan]{title}[/bold bright_cyan]",
        subtitle=subtitle,
        border_style="bright_blue",
        box=box.ROUNDED,
        padding=(1, 2),
    )


def print_panel(title: str, renderable: Any, *, subtitle: str | None = None) -> None:
    console.print(panel(title, renderable, subtitle=subtitle))


def print_key_value_panel(title: str, values: list[tuple[str, Any]]) -> None:
    """Print labeled values as a compact, aligned information panel."""
    rows = Table.grid(padding=(0, 2))
    rows.add_column(style="bold bright_cyan", justify="right")
    rows.add_column(style="white")
    for label, value in values:
        rows.add_row(safe(label), safe(value))
    print_panel(title, rows)


def print_section(title: str, *renderables: Any) -> None:
    """Print multiple renderables under one titled panel."""
    print_panel(title, Group(*renderables))

