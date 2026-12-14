using System.IO;
using CTFAK.Utils;
using SevenZipNET;

namespace CTFAK.MMFParser.EXE
{
    public class APK
    {
        public GameData GameData;

        public void ParseAPK(string path)
        {
            Settings.GameType = GameType.Android;
            Settings.Unicode = true;
            
            Logger.Log("Unpacking APK");
            
            var ccnPath = $"{Settings.DumpPath}/Unpacked/res/raw/application.ccn";
            if (PortableNative.Enabled)
            {
                // 7za.exe only exists on Windows; the game data is a single entry.
                Directory.CreateDirectory(Path.GetDirectoryName(ccnPath));
                using (var zip = Ionic.Zip.ZipFile.Read(path))
                using (var output = File.Create(ccnPath))
                {
                    var entry = zip["res/raw/application.ccn"];
                    if (entry == null) throw new FileNotFoundException("res/raw/application.ccn is not in the APK", path);
                    entry.Extract(output);
                }
            }
            else
            {
                var extractor = new SevenZipExtractor(path);
                extractor.ProgressUpdated += a => Logger.Log($"Unpacking: {a}%");
                
                Directory.CreateDirectory($"{Settings.DumpPath}/Unpacked");
                extractor.ExtractAll($"{Settings.DumpPath}/Unpacked",true,true);
            }
            
            var applicationReader = new ByteReader(ccnPath,FileMode.Open);
            GameData = new GameData();
            Program.CleanData = GameData;
            GameData.Read(applicationReader);
            
        }
    }
}