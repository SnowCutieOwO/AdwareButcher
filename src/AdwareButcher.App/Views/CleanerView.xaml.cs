using System.ComponentModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using AdwareButcher.App.Common;

namespace AdwareButcher.App.Views;

public partial class CleanerView : UserControl
{
    private MainViewModel? _viewModel;

    public CleanerView()
    {
        InitializeComponent();
        DataContextChanged += OnDataContextChanged;
        Loaded += (_, _) => ApplyTagColumnWidth();
    }

    private void OnDataContextChanged(object sender, DependencyPropertyChangedEventArgs e)
    {
        if (_viewModel is not null)
        {
            _viewModel.PropertyChanged -= OnViewModelPropertyChanged;
        }

        _viewModel = DataContext as MainViewModel;
        if (_viewModel is not null)
        {
            _viewModel.PropertyChanged += OnViewModelPropertyChanged;
        }

        ApplyTagColumnWidth();
    }

    private void OnViewModelPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(MainViewModel.ShowAll))
        {
            ApplyTagColumnWidth();
        }
    }

    private void ApplyTagColumnWidth()
    {
        // Compact mode only needs room for the severity pill. Detailed mode adds
        // publisher / path / type pills, so the column expands to the old width.
        bool detailed = _viewModel?.ShowAll == true;
        TagColumn.Width = new DataGridLength(detailed ? 560 : 150);
    }

    private void Grid_PreviewMouseRightButtonDown(object sender, MouseButtonEventArgs e)
    {
        var row = FindAncestor<DataGridRow>(e.OriginalSource as DependencyObject);
        if (row is null) return;

        row.IsSelected = true;
        Grid.SelectedItem = row.Item;
    }

    private void Grid_ContextMenuOpening(object sender, ContextMenuEventArgs e)
    {
        if (Grid.SelectedItem is not ItemRow)
        {
            e.Handled = true;
            return;
        }

        Grid.ContextMenu.DataContext = Grid.SelectedItem;
    }

    private async void UninstallRow_Click(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is not ItemRow row) return;
        if (DataContext is not MainViewModel vm) return;

        await vm.UninstallRowsAsync(new[] { row });
    }

    private void LocateRow_Click(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is not ItemRow row) return;
        if (DataContext is not MainViewModel vm) return;

        vm.Locate(row);
    }

    private static T? FindAncestor<T>(DependencyObject? current) where T : DependencyObject
    {
        while (current is not null)
        {
            if (current is T match) return match;
            current = VisualTreeHelper.GetParent(current);
        }
        return null;
    }
}
