中国人

使用方法：
1、将仓库中的MetadataLoader.cpp 文件下载到电脑上

2、打开unity引擎根目录，通常情况下应该在vm文件夹下面， 可根据自己引擎版本调整查找路径。以unity2022.3为例：‪C:\ProgramFiles\Unity\Hub\Editor\2022.3.62f3\Editor\Data\il2cpp\libil2cpp\vm\MetadataLoader.cpp

3、按正常方式打包游戏，以前怎么打包现在换完MetadataLoader也一样。

4、根据你自己下载metadataEmbedder.exe的程序路径利用cmd控制台运行程序（示例："D:\metadataEmbedder1\x64\Release\metadataEmbedder1.exe"）

5、根据控制台提示分别在导出生成的游戏文件夹下面找到 gameassembly.dll 和 global-metadata.dat文件

6、将路径分别输入控制台中按enter件运行加密程序

7、加密成功后global-metadata.dat 文件会被嵌入gameassembly.dll中并加密

8、在发布游戏前将原始的global-metadata.dat 文件删除或连带整个Metadata文件夹删除均可。

9、游戏开发者切记，如果使用了本人开发的加密程序，但是游戏创作者决定不再使用此加密程序，需要将MetadataLoader替换回原版unity MetadataLoader，否则打包出来的游戏运行会发生报错。


English

1、Download the MetadataLoader.cpp file from this repository to your computer.

2、Open your Unity installation directory and locate the MetadataLoader.cpp file under the vm folder. The exact path may vary depending on your Unity version. 
   For Unity 2022.3, the default path is: C:\Program Files\Unity\Hub\Editor\2022.3.62f3\Editor\Data\il2cpp\libil2cpp\vm\MetadataLoader.cpp
   
3、Replace the original MetadataLoader.cpp with the one provided in this repository.

4、Build your game normally. After replacing MetadataLoader.cpp, the build process remains the same as before.

5、Open Command Prompt and run metadataEmbedder.exe from the folder where you downloaded or built it. Example: "D:\metadataEmbedder1\x64\Release\metadataEmbedder1.exe"

6、When prompted by the console, locate the following files inside your exported game build folder: GameAssembly.dll and global-metadata.dat

7、Enter the full paths of these files into the console and press Enter to run the encryption process.

8、After encryption is completed successfully, global-metadata.dat will be embedded into GameAssembly.dll and encrypted.

9、Before publishing the game, delete the original global-metadata.dat file. You may also delete the entire Metadata folder if needed.

10、Important for developers:
   If you decide to stop using this encryption tool in the future, you must restore the original Unity MetadataLoader.cpp.
   Otherwise, games built with the modified MetadataLoader may fail to run correctly.
