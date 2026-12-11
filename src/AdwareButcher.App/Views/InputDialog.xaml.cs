using System.Windows;

namespace AdwareButcher.App.Views;

public partial class InputDialog : Window
{
    private InputDialog(string title, string label, string initial)
    {
        InitializeComponent();
        Title = title;
        LabelText.Text = label;
        ValueBox.Text = initial;
        Loaded += (_, _) => { ValueBox.Focus(); ValueBox.SelectAll(); };
    }

    public static string? Prompt(Window? owner, string title, string label, string initial)
    {
        var dialog = new InputDialog(title, label, initial) { Owner = owner };
        return dialog.ShowDialog() == true ? dialog.ValueBox.Text.Trim() : null;
    }

    private void OnOk(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrWhiteSpace(ValueBox.Text)) return;
        DialogResult = true;
    }
}
