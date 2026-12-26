# executor dylib — plain clang build (no Theos). Run on macOS with Xcode CLT.
SDK := $(shell xcrun --sdk iphoneos --show-sdk-path)
CLANG := clang++
OUT := build/libexecutor.dylib

LUAU_BASEDIR := src/3rdparty/luau
LUAU_ALL_SUBDIRS := Analysis Ast CodeGen Common Compiler Config EqSat Require VM
LUAU_BUILD_SUBDIRS := Ast CodeGen Compiler VM
LUAU_INCLUDE := $(foreach dir,$(LUAU_ALL_SUBDIRS),-I$(LUAU_BASEDIR)/$(dir)/include -I$(LUAU_BASEDIR)/$(dir)/src)

CXXFLAGS := -std=c++17 -O2 -arch arm64 -isysroot $(SDK) -miphoneos-version-min=14.0 \
    $(if $(SAFE),-DEXECUTOR_SAFE_MODE) \
    -fobjc-arc -fvisibility=hidden -Wno-deprecated-declarations \
    -Wno-nontrivial-memcall -Wno-unused-but-set-variable $(LUAU_INCLUDE) -Isrc

LDFLAGS := -dynamiclib -arch arm64 -isysroot $(SDK) -miphoneos-version-min=14.0 \
    -install_name @executable_path/libexecutor.dylib \
    -framework Foundation -framework UIKit -framework Metal -framework MetalKit \
    -framework QuartzCore -framework CoreGraphics

OUR_SOURCES := $(shell find src -maxdepth 1 -type f \( -iname "*.mm" -o -iname "*.cpp" \)) \
    $(shell find src/gestures -type f \( -iname "*.mm" -o -iname "*.cpp" \) 2>/dev/null) \
    $(shell find src/3rdparty/imgui -type f \( -iname "*.mm" -o -iname "*.cpp" \)) \
    $(foreach dir,$(LUAU_BUILD_SUBDIRS),$(shell find $(LUAU_BASEDIR)/$(dir)/src -type f \( -iname "*.cpp" -o -iname "*.c" \)))

OBJECTS := $(OUR_SOURCES:%.mm=build/%.mm.o)
OBJECTS := $(OBJECTS:%.cpp=build/%.cpp.o)
OBJECTS := $(OBJECTS:%.c=build/%.c.o)

all: $(OUT)

$(OUT): $(OBJECTS)
	@mkdir -p build
	$(CLANG) $(LDFLAGS) -o $@ $^

build/%.mm.o: %.mm
	@mkdir -p $(dir $@)
	$(CLANG) $(CXXFLAGS) -c $< -o $@

build/%.cpp.o: %.cpp
	@mkdir -p $(dir $@)
	$(CLANG) $(CXXFLAGS) -c $< -o $@

build/%.c.o: %.c
	@mkdir -p $(dir $@)
	$(CLANG) $(CXXFLAGS) -x c++ -c $< -o $@

clean:
	rm -rf build

.PHONY: all clean
