using System.Windows;

namespace AdwareButcher.App.Views;

public partial class TagDialog : Window
{
    private TagDialog(string initial)
    {
        InitializeComponent();
        TagBox.Text = initial;
        Loaded += (_, _) => { TagBox.Focus(); TagBox.SelectAll(); };
    }

    public static string? Prompt(Window? owner, string initial)
    {
        var dialog = new TagDialog(initial) { Owner = owner };
        return dialog.ShowDialog() == true ? dialog.TagBox.Text.Trim() : null;
    }

    private void OnOk(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrWhiteSpace(TagBox.Text)) return;
        DialogResult = true;
    }
}
