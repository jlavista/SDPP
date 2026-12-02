//go:build darwin && cgo && !cli

package main

/*
#cgo CFLAGS: -x objective-c
#cgo LDFLAGS: -framework Cocoa
#import <Cocoa/Cocoa.h>
#include <stdlib.h>
#include <string.h>

// sdppOpenPanel shows a native Open panel and returns the chosen path (malloc'd) or NULL.
static char *sdppOpenPanel(const char *title, int folder) {
	@autoreleasepool {
		NSOpenPanel *p = [NSOpenPanel openPanel];
		[p setMessage:[NSString stringWithUTF8String:title]];
		[p setCanChooseFiles:!folder];
		[p setCanChooseDirectories:folder];
		[p setAllowsMultipleSelection:NO];
		if ([p runModal] != NSModalResponseOK) return NULL;
		return strdup([[[p URL] path] UTF8String]);
	}
}

// sdppSavePanel shows a native Save panel suggesting name and returns the chosen path (malloc'd) or NULL.
static char *sdppSavePanel(const char *name) {
	@autoreleasepool {
		NSSavePanel *p = [NSSavePanel savePanel];
		[p setMessage:@"Save a copy"];
		[p setNameFieldStringValue:[NSString stringWithUTF8String:name]];
		if ([p runModal] != NSModalResponseOK) return NULL;
		return strdup([[[p URL] path] UTF8String]);
	}
}

// sdppInstallMenu adds the standard app and Edit menus so Cmd+C, Cmd+V, Cmd+A, Cmd+Z, Cmd+W and
// Cmd+Q work inside the web view (the webview library creates no menu bar).
static void sdppInstallMenu(void) {
	NSApplication *app = [NSApplication sharedApplication];
	NSMenu *bar = [[NSMenu alloc] init];

	NSMenuItem *appItem = [[NSMenuItem alloc] init];
	NSMenu *appMenu = [[NSMenu alloc] initWithTitle:@"SDPP Desktop"];
	[appMenu addItemWithTitle:@"Hide SDPP Desktop" action:@selector(hide:) keyEquivalent:@"h"];
	[appMenu addItem:[NSMenuItem separatorItem]];
	[appMenu addItemWithTitle:@"Quit SDPP Desktop" action:@selector(performClose:) keyEquivalent:@"q"];
	[appItem setSubmenu:appMenu];
	[bar addItem:appItem];

	NSMenuItem *editItem = [[NSMenuItem alloc] init];
	NSMenu *edit = [[NSMenu alloc] initWithTitle:@"Edit"];
	[edit addItemWithTitle:@"Undo" action:@selector(undo:) keyEquivalent:@"z"];
	NSMenuItem *redo = [edit addItemWithTitle:@"Redo" action:@selector(redo:) keyEquivalent:@"z"];
	[redo setKeyEquivalentModifierMask:(NSEventModifierFlagCommand | NSEventModifierFlagShift)];
	[edit addItem:[NSMenuItem separatorItem]];
	[edit addItemWithTitle:@"Cut" action:@selector(cut:) keyEquivalent:@"x"];
	[edit addItemWithTitle:@"Copy" action:@selector(copy:) keyEquivalent:@"c"];
	[edit addItemWithTitle:@"Paste" action:@selector(paste:) keyEquivalent:@"v"];
	[edit addItemWithTitle:@"Select All" action:@selector(selectAll:) keyEquivalent:@"a"];
	[editItem setSubmenu:edit];
	[bar addItem:editItem];

	NSMenuItem *winItem = [[NSMenuItem alloc] init];
	NSMenu *win = [[NSMenu alloc] initWithTitle:@"Window"];
	[win addItemWithTitle:@"Minimize" action:@selector(performMiniaturize:) keyEquivalent:@"m"];
	[win addItemWithTitle:@"Close" action:@selector(performClose:) keyEquivalent:@"w"];
	[winItem setSubmenu:win];
	[bar addItem:winItem];

	[app setMainMenu:bar];
	[app setWindowsMenu:win];
}
*/
import "C"

import (
	"runtime"
	"unsafe"

	webview "github.com/webview/webview_go"
)

// The Cocoa window and its run loop must stay on the process's main thread.
func init() { runtime.LockOSThread() }

func windowAvailable() bool { return true }

// openWindow shows url in a WebKit window and returns when the window is closed or done is closed.
func openWindow(url string, done <-chan struct{}) error {
	w := webview.New(false)
	if w == nil {
		return errNoWindow
	}
	defer w.Destroy()
	C.sdppInstallMenu()
	w.SetTitle("SDPP Desktop")
	w.SetSize(1200, 880, webview.HintNone)
	closed := make(chan struct{})
	defer close(closed)
	go func() {
		select {
		case <-done:
			w.Dispatch(w.Terminate)
		case <-closed:
		}
	}()
	// onMain runs f on the main thread (the panels are modal Cocoa UI) and waits for it.
	onMain := func(f func()) {
		ran := make(chan struct{})
		w.Dispatch(func() { f(); close(ran) })
		select {
		case <-ran:
		case <-closed:
		}
	}
	goString := func(p *C.char) string {
		if p == nil {
			return ""
		}
		defer C.free(unsafe.Pointer(p))
		return C.GoString(p)
	}
	activeDialogs.Store(&windowDialogs{
		pick: func(title string, folder bool) (path string, err error) {
			ct := C.CString(title)
			defer C.free(unsafe.Pointer(ct))
			f := C.int(0)
			if folder {
				f = 1
			}
			onMain(func() { path = goString(C.sdppOpenPanel(ct, f)) })
			return path, nil
		},
		save: func(name string) (path string, err error) {
			cn := C.CString(name)
			defer C.free(unsafe.Pointer(cn))
			onMain(func() { path = goString(C.sdppSavePanel(cn)) })
			return path, nil
		},
	})
	defer activeDialogs.Store(nil)
	w.Navigate(url)
	w.Run()
	return nil
}
