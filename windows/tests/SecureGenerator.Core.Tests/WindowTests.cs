global using System.IO;
using System.Windows;
using System.Windows.Controls;
using SecureGenerator.App;
using SecureGenerator.Core.Crypto;
using Xunit;

namespace SecureGenerator.Core.Tests;

[CollectionDefinition("Window", DisableParallelization = true)]
public class WindowCollection { }

[Collection("Window")]
public class WindowTests
{
    [Fact]
    public async Task GeneratorWindowSavesAllLevelPairs()
    {
        var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var thread = new Thread(() =>
        {
            var previous = Environment.GetEnvironmentVariable("SG_VAULT_PATH");
            try
            {
                var path = Path.Combine(Path.GetTempPath(), "sg-window-" + Guid.NewGuid());
                Environment.SetEnvironmentVariable("SG_VAULT_PATH", path);
                var host = new AppHost();
                typeof(SecureGenerator.App.App).GetProperty("Host")!.SetValue(null, host);
                host.Store.Create(Guid.NewGuid().ToString(), KdfParameters.Production, host.Identity.DeviceId);
                var window = new MainWindow();
                T Find<T>(string id) => (T)window.FindName(id);
                var pages = Find<TabControl>("Pages");
                Assert.Equal(2, pages.Items.Count);
                int[] sizes = [5, 8, 10];
                for (int l = 0; l < 3; l++)
                for (int p = 0; p < 3; p++)
                {
                    Find<RadioButton>("Login" + l).IsChecked = true;
                    Find<RadioButton>("Password" + p).IsChecked = true;
                    Find<Button>("GenerateButton").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                    Assert.Equal(sizes[l], Find<TextBox>("LoginOut").Text.Length);
                    Assert.Equal(sizes[p], Find<TextBox>("PasswordOut").Text.Length);
                }
                pages.SelectedIndex = 1;
                Assert.Equal(9, Find<ListBox>("HistoryList").Items.Count);
                window.AllowClose();
                window.Close();
                host.Store.Dispose();
                done.SetResult();
            }
            catch (Exception error) { done.SetException(error); }
            finally { Environment.SetEnvironmentVariable("SG_VAULT_PATH", previous); }
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        await done.Task;
    }
}
