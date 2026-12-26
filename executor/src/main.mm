#define IMGUI_DEFINE_MATH_OPERATORS

#include <Foundation/Foundation.h>
#include <UIKit/UIKit.h>
#include <MetalKit/MetalKit.h>
#include <Metal/Metal.h>
#include <mach-o/dyld.h>
#include <dlfcn.h>
#include <unistd.h>
#include <string>
#include <vector>
#include <algorithm>

#include "main.h"
#include "exploit.h"
#include "debuglog.h"
#include "Luau/Common.h"
#include "3rdparty/imgui/imgui.h"
#include "3rdparty/imgui/impl/metal.h"

#define kWidth  [UIScreen mainScreen].bounds.size.width
#define kHeight [UIScreen mainScreen].bounds.size.height

@class ExecutorInputView;

@interface ImGuiDrawView () <MTKViewDelegate>
@property (nonatomic, strong) id <MTLDevice> device;
@property (nonatomic, strong) id <MTLCommandQueue> commandQueue;
@property (nonatomic, strong) ExecutorInputView *inputView;
@property (nonatomic, assign) BOOL keyboardActive;
@property (nonatomic, strong) UITouch *trackedTouch;
@end

// ------------------------------------------------------------------ software keyboard bridge
// The hidden UITextView stays first responder while ImGui wants text input.
// Its content is always reset to a single sentinel space; every edit is
// diffed against the sentinel and forwarded to ImGui as characters (insert)
// or Backspace key presses (delete). The sentinel guarantees backspace is
// always detectable even when the ImGui buffer is empty.

static NSString *const kInputSentinel = @" ";

struct PendingKeyRepeat { ImGuiKey key; int count; };
static std::vector<PendingKeyRepeat> g_keyRepeats;   // held N frames (backspace etc.)
static std::vector<ImGuiKey> g_momentaryKeys;        // single-frame presses (arrows etc.)
static std::vector<ImGuiKey> g_frameKeyUps;          // released after the frame they went down
static std::vector<ImGuiKey> g_heldMods;             // modifier keys held via hardware kb

static void queueKeyRepeat(ImGuiKey key) {
    for (auto &kp : g_keyRepeats)
        if (kp.key == key) { kp.count++; return; }
    g_keyRepeats.push_back({key, 1});
}

static void queueMomentaryKey(ImGuiKey key) {
    g_momentaryKeys.push_back(key);
}

static bool modifierKeyHeld(ImGuiKey key) {
    for (ImGuiKey k : g_heldMods)
        if (k == key) return true;
    return false;
}

static bool imgui_key_for_press(NSString *key, ImGuiKey *out, bool *isModifier);

@interface ExecutorInputView : UITextView <UITextViewDelegate>
@end

@implementation ExecutorInputView {
    NSString *_previousText;
}

- (instancetype)init {
    self = [super initWithFrame:CGRectMake(0, 0, 1, 1)];
    if (self) {
        self.delegate = self;
        self.alpha = 0.02;
        self.userInteractionEnabled = NO;
        self.autocorrectionType = UITextAutocorrectionTypeNo;
        self.autocapitalizationType = UITextAutocapitalizationTypeNone;
        self.spellCheckingType = UITextSpellCheckingTypeNo;
        self.smartQuotesType = UITextSmartQuotesTypeNo;
        self.smartDashesType = UITextSmartDashesTypeNo;
        self.smartInsertDeleteType = UITextSmartInsertDeleteTypeNo;
        self.keyboardAppearance = UIKeyboardAppearanceDark;
        self.tintColor = [UIColor clearColor];
        [self resetToSentinel];
    }
    return self;
}

- (void)resetToSentinel {
    _previousText = kInputSentinel;
    self.text = kInputSentinel;
    self.selectedRange = NSMakeRange(kInputSentinel.length, 0);
}

- (BOOL)textView:(UITextView *)textView shouldChangeTextInRange:(NSRange)range replacementString:(NSString *)string {
    return YES;
}

- (void)textViewDidChange:(UITextView *)textView {
    // While an IME composition (marked text) is in flight, don't touch the
    // field — resetting would cancel the composition.
    if (textView.markedTextRange) {
        _previousText = textView.text;
        return;
    }

    NSString *oldText = _previousText ?: @"";
    NSString *newText = textView.text ?: @"";
    NSUInteger oldLen = oldText.length, newLen = newText.length;

    NSUInteger prefix = 0;
    while (prefix < oldLen && prefix < newLen &&
           [oldText characterAtIndex:prefix] == [newText characterAtIndex:prefix])
        prefix++;
    NSUInteger suffix = 0;
    while (suffix < oldLen - prefix && suffix < newLen - prefix &&
           [oldText characterAtIndex:oldLen - 1 - suffix] ==
           [newText characterAtIndex:newLen - 1 - suffix])
        suffix++;

    NSUInteger deleted = oldLen - prefix - suffix;
    NSString *inserted = [newText substringWithRange:
                          NSMakeRange(prefix, newLen - prefix - suffix)];

    if (deleted > 0) {
        NSString *gone = [oldText substringWithRange:NSMakeRange(prefix, deleted)];
        __block int n = 0;
        [gone enumerateSubstringsInRange:NSMakeRange(0, gone.length)
                                  options:NSStringEnumerationByComposedCharacterSequence
                               usingBlock:^(NSString *s, NSRange r, NSRange e, BOOL *stop) { n++; }];
        for (int i = 0; i < n; i++) queueKeyRepeat(ImGuiKey_Backspace);
    }
    if (inserted.length)
        ImGui::GetIO().AddInputCharactersUTF8(inserted.UTF8String);

    [self resetToSentinel];
}

- (void)pressesBegan:(NSSet<UIPress *> *)presses withEvent:(UIEvent *)event {
    for (UIPress *press in presses) {
        ImGuiKey key; bool isMod;
        if (!imgui_key_for_press(press.key, &key, &isMod)) {
            [super pressesBegan:[NSSet setWithObject:press] withEvent:event];
            continue;
        }
        if (isMod) {
            if (!modifierKeyHeld(key)) {
                g_heldMods.push_back(key);
                ImGui::GetIO().AddKeyEvent(key, true);
            }
        } else {
            queueMomentaryKey(key);
        }
    }
}

- (void)pressesEnded:(NSSet<UIPress *> *)presses withEvent:(UIEvent *)event {
    for (UIPress *press in presses) {
        ImGuiKey key; bool isMod;
        if (!imgui_key_for_press(press.key, &key, &isMod) || !isMod) continue;
        for (size_t i = 0; i < g_heldMods.size(); i++) {
            if (g_heldMods[i] == key) { g_heldMods.erase(g_heldMods.begin() + i); break; }
        }
        ImGui::GetIO().AddKeyEvent(key, false);
    }
}

- (void)pressesCancelled:(NSSet<UIPress *> *)presses withEvent:(UIEvent *)event {
    [self pressesEnded:presses withEvent:event];
}
@end

static bool imgui_key_for_press(NSString *key, ImGuiKey *out, bool *isModifier) {
    *isModifier = false;
    if ([key isEqualToString:UIKeyInputUpArrow])    { *out = ImGuiKey_UpArrow; return true; }
    if ([key isEqualToString:UIKeyInputDownArrow])  { *out = ImGuiKey_DownArrow; return true; }
    if ([key isEqualToString:UIKeyInputLeftArrow])  { *out = ImGuiKey_LeftArrow; return true; }
    if ([key isEqualToString:UIKeyInputRightArrow]) { *out = ImGuiKey_RightArrow; return true; }
    if ([key isEqualToString:UIKeyInputPageUp])     { *out = ImGuiKey_PageUp; return true; }
    if ([key isEqualToString:UIKeyInputPageDown])   { *out = ImGuiKey_PageDown; return true; }
    if ([key isEqualToString:UIKeyInputHome])       { *out = ImGuiKey_Home; return true; }
    if ([key isEqualToString:UIKeyInputEnd])        { *out = ImGuiKey_End; return true; }
    if ([key isEqualToString:UIKeyInputEscape])     { *out = ImGuiKey_Escape; return true; }
    if ([key isEqualToString:UIKeyInputDelete])     { *out = ImGuiKey_Backspace; return true; }
    if ([key isEqualToString:@"\t"])                { *out = ImGuiKey_Tab; return true; }
    if ([key isEqualToString:UIKeyInputLeftShift] || [key isEqualToString:UIKeyInputRightShift]) {
        *out = ImGuiKey_ModShift; *isModifier = true; return true;
    }
    if ([key isEqualToString:UIKeyInputLeftControl] || [key isEqualToString:UIKeyInputRightControl]) {
        *out = ImGuiKey_ModCtrl; *isModifier = true; return true;
    }
    if ([key isEqualToString:UIKeyInputLeftAlt] || [key isEqualToString:UIKeyInputRightAlt]) {
        *out = ImGuiKey_ModAlt; *isModifier = true; return true;
    }
    if ([key isEqualToString:UIKeyInputLeftGUI] || [key isEqualToString:UIKeyInputRightGUI]) {
        *out = ImGuiKey_ModSuper; *isModifier = true; return true;
    }
    return false;
}

@implementation ImGuiDrawView

static bool showMenu = false;
static char scriptBuf[8192] = "";

- (instancetype)initWithNibName:(nullable NSString *)name bundle:(nullable NSBundle *)bundle {
    self = [super initWithNibName:name bundle:bundle];

    self.device = MTLCreateSystemDefaultDevice();
    self.commandQueue = [self.device newCommandQueue];
    if (!self.device) abort();

    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGuiIO &io = ImGui::GetIO();
    ImGui::StyleColorsDark();

    ImVector<ImWchar> ranges;
    ImFontGlyphRangesBuilder builder;
    builder.AddRanges(io.Fonts->GetGlyphRangesKorean());
    builder.AddRanges(io.Fonts->GetGlyphRangesChineseFull());
    builder.AddRanges(io.Fonts->GetGlyphRangesChineseSimplifiedCommon());
    builder.AddRanges(io.Fonts->GetGlyphRangesJapanese());
    builder.AddRanges(io.Fonts->GetGlyphRangesCyrillic());
    builder.AddRanges(io.Fonts->GetGlyphRangesThai());
    builder.AddRanges(io.Fonts->GetGlyphRangesVietnamese());
    builder.AddRanges(io.Fonts->GetGlyphRangesDefault());
    builder.BuildRanges(&ranges);

    io.Fonts->AddFontFromFileTTF("/System/Library/Fonts/CoreUI/SFUIRounded.ttf", 45.0f, NULL, ranges.Data);
    ImGui_ImplMetal_Init(self.device);

    io.GetClipboardTextFn = [](void *) -> const char * {
        static std::string clip;
        NSString *s = [UIPasteboard generalPasteboard].string;
        clip = s ? [s UTF8String] : "";
        return clip.c_str();
    };
    io.SetClipboardTextFn = [](void *, const char *text) {
        NSString *s = [NSString stringWithUTF8String:text ? text : ""];
        dispatch_async(dispatch_get_main_queue(), ^{
            [UIPasteboard generalPasteboard].string = s;
        });
    };

    return self;
}

+ (void)showChange:(BOOL)open {
    showMenu = open;
}

+ (BOOL)menuVisible {
    return showMenu;
}

- (MTKView *)mtkView {
    return (MTKView *)self.view;
}

- (void)loadView {
    self.view = [[MTKView alloc] initWithFrame:CGRectMake(0, 0, kWidth, kHeight)];
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.mtkView.device = self.device;
    self.mtkView.delegate = self;
    self.mtkView.clearColor = MTLClearColorMake(0, 0, 0, 0);
    self.mtkView.backgroundColor = [UIColor colorWithRed:0 green:0 blue:0 alpha:0];
    self.mtkView.clipsToBounds = YES;

    self.inputView = [[ExecutorInputView alloc] init];
    [self.view addSubview:self.inputView];

    UIPanGestureRecognizer *scrollPan = [[UIPanGestureRecognizer alloc]
        initWithTarget:self action:@selector(handleScrollPan:)];
    scrollPan.minimumNumberOfTouches = 2;
    scrollPan.maximumNumberOfTouches = 2;
    scrollPan.cancelsTouchesInView = NO;
    [self.view addGestureRecognizer:scrollPan];
}

- (void)handleScrollPan:(UIPanGestureRecognizer *)pan {
    CGPoint translation = [pan translationInView:self.view];
    float dy = (float)translation.y;
    if (dy != 0.0f) {
        ImGui::GetIO().AddMouseWheelEvent(0.0f, dy / 40.0f);
        [pan setTranslation:CGPointZero inView:self.view];
    }
}

#pragma mark - Interaction

- (void)routeTrackedTouchDown:(BOOL)down {
    if (!_trackedTouch) return;
    CGPoint p = [_trackedTouch locationInView:self.view];
    ImGuiIO &io = ImGui::GetIO();
    io.AddMousePosEvent((float)p.x, (float)p.y);
    io.AddMouseButtonEvent(0, down);
}

- (void)touchesBegan:(NSSet<UITouch *> *)touches withEvent:(UIEvent *)event {
    if (!_trackedTouch) _trackedTouch = touches.anyObject;
    [self routeTrackedTouchDown:YES];
}

- (void)touchesMoved:(NSSet<UITouch *> *)touches withEvent:(UIEvent *)event {
    if (_trackedTouch && [touches containsObject:_trackedTouch]) {
        CGPoint p = [_trackedTouch locationInView:self.view];
        ImGui::GetIO().AddMousePosEvent((float)p.x, (float)p.y);
    }
}

- (void)touchesEnded:(NSSet<UITouch *> *)touches withEvent:(UIEvent *)event {
    if (_trackedTouch && [touches containsObject:_trackedTouch]) {
        [self routeTrackedTouchDown:NO];
        _trackedTouch = nil;
    }
}

- (void)touchesCancelled:(NSSet<UITouch *> *)touches withEvent:(UIEvent *)event {
    [self touchesEnded:touches withEvent:event];
}

#pragma mark - MTKViewDelegate

- (void)drawInMTKView:(MTKView *)view {
    ImGuiIO &io = ImGui::GetIO();
    io.DisplaySize = {(float)view.bounds.size.width, (float)view.bounds.size.height};
    [self.view setUserInteractionEnabled:showMenu];

    CGFloat framebuffer_scale = view.window.screen.nativeScale ?: UIScreen.mainScreen.nativeScale;
    io.DisplayFramebufferScale = {(float)framebuffer_scale, (float)framebuffer_scale};
    io.DeltaTime = 1 / float(view.preferredFramesPerSecond ?: 60);

    id<MTLCommandBuffer> commandBuffer = [self.commandQueue commandBuffer];
    MTLRenderPassDescriptor *renderPassDescriptor = view.currentRenderPassDescriptor;
    if (renderPassDescriptor != nil) {
        id<MTLRenderCommandEncoder> renderEncoder = [commandBuffer renderCommandEncoderWithDescriptor:renderPassDescriptor];

        // Deliver queued key presses. A key stays down for exactly one rendered
        // frame so IsKeyPressed() registers it; repeats (e.g. backspace) are
        // metered one press per frame.
        for (auto &kp : g_keyRepeats) {
            io.AddKeyEvent(kp.key, true);
            kp.count--;
            g_frameKeyUps.push_back(kp.key);
        }
        g_keyRepeats.erase(std::remove_if(g_keyRepeats.begin(), g_keyRepeats.end(),
            [](const PendingKeyRepeat &kp) { return kp.count <= 0; }), g_keyRepeats.end());
        for (ImGuiKey key : g_momentaryKeys) {
            io.AddKeyEvent(key, true);
            g_frameKeyUps.push_back(key);
        }
        g_momentaryKeys.clear();

        ImGui_ImplMetal_NewFrame(renderPassDescriptor);
        ImGui::NewFrame();

        ImFont *font = ImGui::GetFont();
        font->Scale = 14.0f / font->FontSize;

        ImGui::SetNextWindowPos(ImVec2((kWidth / 2) - 200, (kHeight / 2) - 150), ImGuiCond_FirstUseEver);
        ImGui::SetNextWindowSize(ImVec2(400, 300), ImGuiCond_FirstUseEver);

        if (showMenu) {
            ImGui::Begin("Executor", &showMenu);
            ImGui::Text("exploit_state = 0x%lX", (uintptr_t)exploit_state);

            ImGui::InputTextMultiline("##script", scriptBuf, sizeof(scriptBuf),
                                      ImVec2(-1, 140));

            if (ImGui::Button("Execute", ImVec2(-1, 30)) && exploit_state) {
                std::string source(scriptBuf);
                dispatch_async(dispatch_get_main_queue(), ^{
                    execute_script(source);
                });
            }

            if (ImGui::CollapsingHeader("Debug Log", ImGuiTreeNodeFlags_DefaultOpen)) {
                std::string logs = exec_log_snapshot();
                ImGui::BeginChild("##debuglog", ImVec2(-1, -1), true);
                ImGui::TextUnformatted(logs.c_str());
                if (ImGui::GetScrollY() >= ImGui::GetScrollMaxY())
                    ImGui::SetScrollHereY(1.0f);
                ImGui::EndChild();
            }

            ImGui::End();
        }

        // Show/hide the software keyboard based on whether an ImGui widget
        // currently wants text input. The hidden UITextView is the first
        // responder; its edits are forwarded back into ImGui.
        BOOL wantKeyboard = showMenu && io.WantTextInput;
        if (wantKeyboard && !self.keyboardActive) {
            [self.inputView becomeFirstResponder];
            self.keyboardActive = YES;
        } else if (!wantKeyboard && self.keyboardActive) {
            [self.inputView resignFirstResponder];
            self.keyboardActive = NO;
        }

        ImGui::Render();
        for (ImGuiKey key : g_frameKeyUps)
            io.AddKeyEvent(key, false);
        g_frameKeyUps.clear();
        ImDrawData *draw_data = ImGui::GetDrawData();
        ImGui_ImplMetal_RenderDrawData(draw_data, commandBuffer, renderEncoder);

        [renderEncoder endEncoding];
        [commandBuffer presentDrawable:view.currentDrawable];
    }
    [commandBuffer commit];
}

- (void)mtkView:(MTKView *)view drawableSizeWillChange:(CGSize)size {}

static int exec_luau_assert_handler(const char *expr, const char *file, int line, const char *fn) {
    const char *base = strrchr(file, '/');
    exec_log("[LUAU_ASSERT] %s (%s:%d in %s)", expr, base ? base + 1 : file, line, fn ? fn : "?");
    return 0; // non-fatal: log instead of brk 1 trap
}

void __attribute__((constructor)) initialize() {
    exec_log_init();
    Luau::assertHandler() = exec_luau_assert_handler;
    exec_log("dylib loaded (pid %d)", getpid());
#ifdef EXECUTOR_SAFE_MODE
    exec_log("SAFE_MODE active, skipping scanner");
    return;
#endif
    // No code hooks: iOS codesigning kills runtime __text patches. We scan
    // the heap for a live lua_State instead, then call Roblox functions
    // directly (rbx_public_load, task.defer).
    exploit_start_scan();
}

@end
