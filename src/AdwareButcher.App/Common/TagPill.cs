using System.Windows.Media;

namespace AdwareButcher.App.Common;

/// <summary>A single colored tag chip rendered in the tag column.</summary>
public sealed class TagPill
{
    public required string Text { get; init; }

    public Brush Background { get; init; } = Brushes.Transparent;

    public Brush Foreground { get; init; } = Brushes.Black;

    public Brush Border { get; init; } = Brushes.Transparent;

    public string? ToolTip { get; init; }

    public double MaxWidth { get; init; } = double.PositiveInfinity;
}
