using System.Windows;
using System.Windows.Controls;
using AdwareButcher.App.Common;

namespace AdwareButcher.App.Views;

public partial class CleanupView : UserControl
{
    public CleanupView()
    {
        InitializeComponent();
    }

    private void DeleteSelected_Click(object sender, RoutedEventArgs e)
    {
        if (DataContext is MainViewModel vm) vm.DeleteSelectedCleanupRows();
    }
}
