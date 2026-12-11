using AdwareButcher.App.Common;

namespace AdwareButcher.App;

public partial class MainWindow
{
    public MainWindow()
    {
        InitializeComponent();
        DataContext = new MainViewModel();
    }
}
