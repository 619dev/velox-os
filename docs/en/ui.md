# System UI design

[中文](../ui.md) · [Documentation](README.md)

[Home](../../README.en.md) · [System architecture](architecture.md) · [SDK](sdk.md) · [Application Package](vapp.md)

Design draft 0.1, intended for single-screen mobile devices. This document defines the interaction and visual guidelines between the Shell and the native application. Third-party applications can customize their branding and content layouts, but must adhere to system-defined areas, permission interfaces, input requirements, and accessibility standards. The values used in the prototype comparison have not yet been calibrated on actual devices.

## 1. Information hierarchy and dimensions

Give each page one primary task. The title identifies the current location. Reserve space for content first and put frequent actions within thumb reach in the lower half. Use spacing and font weight for hierarchy. Pair color with icons or text. Default to opaque backgrounds and provide a solid fallback wherever blur is used.

All dimensions in this document are in logical pixels. The shell selects the output ratio based on the device configuration. In web browsers, the default scaling is such that 1 CSS pixel corresponds to 1 logical pixel. Physical pixels are rounded to the nearest value only during final rendering. Font scaling is independent of the output ratio.

| Item | Baseline | Adaptation Rules |
| --- | --- | --- |
| Canvas | Reference size: 360 × 800 | Check widths of 320, 390, 430 simultaneously; consider portrait mode as well. Use actual window dimensions; no model-specific splits required. |
| Spacing | 4, 8, 12, 16, 24, 32 | Default margin: 16; Margin between groups: 24; Margin within the same group: 8. When the width reaches 600, the margin becomes 24. The maximum width for reading columns is 640 |
| Touch Screen | Minimum size: 48 × 48 | Commonly used icons: 24; enlarged hit area without overlapping. The distance between adjacent independent icon buttons is at least 8 |
| Navigation | Top bar minimum height: 56; Bottom action bar minimum height: 64 | Neither the navigation bar nor the action bar includes any system-related security zones. The font size can be enlarged to allow for more menu items |
| Surface | Control rounded corners: 12; Panels: 20; Divider: 1 | For lists, use group titles and dividers. Do not overlay cards on each row. |
| Form | Minimum height for single-line controls: 48; for list rows: 56 | Tags are always displayed. Errors are indicated below the fields. Inputted content is retained. |

### Safe areas and keyboard

The compositor publishes the window size in the current direction and the amount of occlusion on all four sides, covering the opening, status bar, navigation area, and hand detection zones. The maximum inward contraction value is taken from the sum of occlusions on each side. The background can extend to the edges, but buttons and text must be within the safe zone. The host is mapped to the [CSS Safe Zone environment variable](https://www.w3.org/TR/css-env-1/). If mapping is not available, the host will directly reduce the content viewport and report zero inward contraction to the page. Double deduction is prohibited.

When the docked keyboard appears at the bottom, the visible window is resized. The remaining obscured area is recalculated, and the keyboard height cannot be reduced again. The floating keyboard only reports the obscured rectangle. The editor scrolls so that both the cursor and the candidate window are visible. After folding back, the original reading anchor point remains intact. During rotation, the size, safe zone, and input coordinates are updated accordingly. Previous touch sequences are canceled.

## 2. Visual tokens

| Semantics | Light Color | Dark Color | Purpose |
| --- | --- | --- | --- |
| canvas | #F5F7FA | #101418 | Page background color |
| surface | #FFFFFF | #1B222A | Menus, panels, and input areas |
| text | #15202B | #F2F5F8 | Title and Body |
| muted | #475569 | #B6C2CF | Auxiliary information |
| accent | #005BB8 | #8FC5FF | Main operations, selection, and focus |
| onAccent | #FFFFFF | #092644 | Main button text |
| danger | #B42318 | #FFB4AB | Risky and destructive operations |
| success | #146C43 | #82DBAB | Success status |
| outline | #697586 | #95A3B5 | Required control boundaries |

The contrast for regular text is at least 4.5:1. For large characters and key non-text controls, the contrast requirement is at least 3:1. The main buttons are designed with onAccent attribute; other semantic elements have their foreground set to canvas or surface. Overlays, presses, and high-contrast themes are combined into a final composite color. In the disabled state, readable labels are still retained. The focus ring has a width of 2, with an outer offset of 2; both the light and dark backgrounds must be readable.

| Character Level | Font Size / Line Height | Character Weight | Usage |
| --- | --- | --- | --- |
| Main Title | 28 / 36 | 700 | Desktop partition, first-level page |
| Title | 22 / 30 | 600 | Navigation, Popups |
| Text | 16 / 24 | 400 | Notes, Lists, Settings |
| Controls | 16 / 24 | 600 | Buttons, Menus |
| Assistance | 14 / 20 | 400 | Time, explanations, and status |

Prefer the system sans-serif font with language-specific fallback for Chinese, other scripts and emoji. Support 100%–200% scaling with proportional line height. Let long titles wrap. Never truncate safety prompts or action names. Mirror forward and back icons for right-to-left layouts. Preserve the orientation of media controls, numbers and brand marks.

## 3. System UI and focus

| Interface | Main Actions | Boundary States |
| --- | --- | --- |
| Lock screen | View time, battery level, and unlock options | The notification body is hidden by default. Application snapshots are not displayed until the screen is unlocked. If authentication fails, the screen remains locked. |
| Desktop | Click the icon to open; long-press to display application information and uninstall option | Number of columns is calculated based on available width; each column contains at least 72 items. Repeated clicks during startup will be merged; failed attempts can be retried. |
| Status Bar | Displays time, connection status, battery level, and camera usage notifications | Insufficient space, so hiding secondary states. Privacy indicators are drawn by the system; cannot be overridden by applications. |
| Notifications and Control Center | Enter the unified panel by clicking down from the top. First, see the quick controls, then select the application group. | The control items indicate whether the request is in progress, successful, or failed. Direct execution of sensitive actions is prohibited during the lock screen period. |
| Multitasking | Swipe up from the bottom, click the card to return, scroll up to close the card. | The frozen tasks are marked as snapshots, and sensitive windows are represented by icons. Closing and uninstalling are handled separately. |
| Settings | Search, view status, open details and revoke capabilities | Notify services immediately on revocation and show the actual state on failure. Explain which data a destructive action affects. |
| Installation and Updates | View application name, publisher identifier, version, and additional permissions | Unverified icons are not decoded. Different displays for initial installation and updates; forced overwriting is not allowed in case of signature conflicts. |

The synthesis order is as follows: application content, standard system panel and input method, system panel, trusted authorization interface, lock screen. The privacy indicator is visible in any state where data collection is allowed. The modal interface takes precedence; when closed, the control is triggered again. If the original window is no longer valid, it returns to the desktop. During authorization, third-party input methods and floating layers are hidden. When switching between tasks, lock screens, or requesting invalidation, the pop-up window disappears, and the previous confirmation cannot be restored.

## 4. Gestures, animation and alternative controls

| Starting Point and Actions | Prototype Threshold | Results |
| --- | --- | --- |
| Slide up from the bottom at position 24 | Release when displacement reaches 64 | Return to the desktop |
| Stays in the same state after sliding up | Stabilizes at 300 milliseconds after reaching 64, with a drift of no more than 8 | Enables multitasking; takes precedence over returning to the desktop |
| Left and right edges: 16 inward slides | Horizontal displacement reaches 48, which is 1.5 times greater than the vertical displacement | Turn off the keyboard, top layer, and the page; return to the root page on the desktop |
| Scroll down at the top system bar | Vertical displacement reached 48 | Expand control and notification panel |
| Long-click on regular controls | Lasts for 500 milliseconds, with no movement exceeding 8 units | Opens a context menu, providing alternative interfaces for visibility |

Corner conflicts are handled in the order of bottom border, top bar, and sides. After the system takes control, it sends a cancellation request to the application. If the threshold is not reached, the operation is canceled without further notifications. In trusted pop-ups, only cancellations are allowed; switching back to the desktop also requires cancellation. Optional three-key navigation and screen reader actions are provided. Applications must not prevent the system from switching back to the desktop.

Press the feedback button for 80 milliseconds, the floating layer fades in over 160 milliseconds, and the window is switched between positions over 240 milliseconds. The follow-up phase directly affects the displacement; releasing the button means completing or canceling the action from the current position. This process can be interrupted by repeating it. When reducing dynamic effects, scaling and significant displacements should be avoided, with the fade-out lasting no more than 100 milliseconds. Tactile feedback can be disabled; however, any confirmation should not rely solely on vibrations.

## 5. Component states and Notes workflow

- Buttons are defined with default, pressed, focused, busy, and disabled states. The original tags and widths are retained during submission to prevent duplicate submissions. Irreversible actions such as deletion are not set as the default state.
- Short prompts can be used for results that can be undone without interrupting the workflow. Actions that can be revisited in the history or on the page are provided. For persistent issues such as storage failures or permission problems, inline prompts are used. Modal boxes are required only when the user needs to make a choice in order to proceed.
- When editing notes, the message "Saving..." "Saved..." or "Save failed; text is still being edited in the editor" is displayed. Only when the SDK confirms that the current revision has been persisted will the message "Saved..." be displayed. Old requests cannot overwrite the updated edit status.
- After clicking "Add Photo", the system will ask, "Do you allow 'Notes' to use the camera for this purpose?" The options are "Deny" and "Allow only this time". The name is derived from the verified package, and the system provides details about the application's identity. After allowing permission, users can access the photo-taking page. After confirming the photo, users can return to the editor.
- After a refusal or cancellation, the cursor and scrolling position are restored, and no additional pop-ups are displayed automatically. Manual retries are allowed when the device is busy. If the attachment persistence fails, the text remains intact, and it is clearly indicated that the photo was not saved.

## 6. Review checklist

Check the prototype according to the contrast, text scaling, and focus requirements specified in [WCAG 2.2](https://www.w3.org/TR/WCAG22/). Record the results for the native Shell and Web pages separately. The checks should cover themes with varying depths, 320 width, landscape orientation, 200% font size, Chinese-Pinyin combinations, right-to-left layout, keyboard navigation, accessibility for screen readers, reduction of animations, and handling of network disconnections. Ensure that hidden applications are not accessible via screen readers. In permission pop-ups, only the application name and requested content should be read out loud. Changes in save state should be reported only once.
