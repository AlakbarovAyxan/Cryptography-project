"""Consistent, restrained Plotly styling for research dashboard charts."""

from __future__ import annotations

from typing import TypeVar

from plotly.basedatatypes import BaseFigure

FigureT = TypeVar("FigureT", bound=BaseFigure)

APPROACH_COLORS = {
    "ECDSA P-256": "#5597D5",
    "Direct ML-DSA-44": "#9AA9BC",
    "Standalone MTC": "#43A88C",
    "Complete standalone MTC": "#43A88C",
    "Landmark-relative MTC": "#D1A35F",
    "Landmark-relative · cold": "#D1A35F",
    "Landmark-relative · warm": "#78B8A8",
    "Cold · setup plus verification": "#D1A35F",
    "Warm · verification only": "#78B8A8",
    "Median": "#5597D5",
    "P95": "#CF6B72",
}


def polish_figure(fig: FigureT, title: str, *, height: int = 390) -> FigureT:
    """Apply the app's dark, publication-minded chart layout to an existing figure."""
    fig.update_layout(
        title={
            "text": title,
            "x": 0.02,
            "xanchor": "left",
            "y": 0.98,
            "yanchor": "top",
            "yref": "container",
        },
        height=height,
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font={"family": "Arial, sans-serif", "size": 13, "color": "#E8EEF7"},
        title_font={"size": 18, "color": "#E8EEF7"},
        legend={
            "orientation": "h",
            "x": 0,
            "y": 1.05,
            "xanchor": "left",
            "yanchor": "bottom",
            "font": {"size": 12, "color": "#C7D2E0"},
            "bgcolor": "rgba(0,0,0,0)",
        },
        legend_title_text="",
        margin={"l": 76, "r": 34, "t": 110, "b": 72, "autoexpand": True},
        hoverlabel={
            "bgcolor": "#162338",
            "bordercolor": "#40516A",
            "font": {"color": "#E8EEF7", "size": 13},
        },
        bargap=0.34,
        uniformtext={"minsize": 12, "mode": "hide"},
    )
    fig.update_xaxes(
        showgrid=False,
        zeroline=False,
        showline=True,
        linecolor="#34445A",
        tickfont={"size": 12, "color": "#B9C5D4"},
        title_font={"size": 13, "color": "#D5DEEA"},
        title_standoff=16,
        automargin=True,
    )
    fig.update_yaxes(
        showgrid=True,
        gridcolor="#263449",
        gridwidth=1,
        zeroline=False,
        showline=False,
        tickfont={"size": 12, "color": "#B9C5D4"},
        title_font={"size": 13, "color": "#D5DEEA"},
        title_standoff=12,
        automargin=True,
    )
    return fig
