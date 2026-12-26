# How the engine works

What is known about the engine of Killzone (PS2), mainly its object system and its renderer. It explains the names in
`ghidra/hand_SCUS.txt`; the addresses are those of `SCUS_974.02`.

**How sure is it?** Most of it was read from the code and then used by an external renderer that shows the running game (a static
recompilation of it). Its pictures were compared with those of the game in all 36 levels of the campaign, so a wrong rule shows.
What was only read from the code is marked "(code)", and what is a guess is marked "(assumed)".

| Table | Content |
|---|---|
| `ghidra/classes_SCUS.tsv` | 577 classes: base class, size, id, class record, factory, vtables |
| `ghidra/fields_SCUS.tsv` | 1,387 fields with the engine's own names, types, offsets, getters and setters |
| `ghidra/virtuals_SCUS.tsv` | virtual functions of each class that are new or differ from the base class |
| `ghidra/methods_SCUS.tsv` | methods that scripts can call |
| `ghidra/data_SCUS.tsv` | global variables, tables and vtables |
| `ghidra/structs_SCUS.tsv` | offsets in structures that the engine does not describe itself |
| `ghidra/vuprograms_SCUS.tsv` | pieces of VU1 microcode with the engine's own names |
| `ghidra/regions_SCUS.tsv` | the same functions and variables in both PAL versions |

## Conventions

- **Axes:** right-handed, +Z up, +Y forward. One unit is about one metre (assumed, but everything fits).
- **Matrices:** row vectors, translation in the last row. A child's matrix comes first: `child * parent`.
- **Colours:** stored as blue, green, red, alpha (`color_FloatToRGBA8`, `cvt_StringToColor`). All maths is done on the values that
  go to the screen. As a factor, the byte 128 is 1.0, so the largest one is 255/128.
- **Pointers to methods:** `{s16 this delta, s16 index, u32 function}`. Index -1 means not virtual. Otherwise the function is in
  the vtable at `index * 4 - 4`.
- **Vtables** start with two empty words, and the first function is at +0x08.
- **Offsets of fields** in the reflection are stored plus one, so that 0 can mean "none".

## Classes, fields and types

This part was read from the code. The class records are the same in three memory dumps of different levels. There are two type
systems side by side.

**1. C++ casts.** A type info has a name, a size and a list of base classes with their offsets. `rtti_CastTo` (`0x00172458`) walks
that list, so objects can have several bases. Mesh resources do: their second base is at +0x10.

**2. Reflection**, for files, scripts and the editor. Each class has a record that code builds at start-up: name, base class, id,
size, factory, fields and script methods (`structs_SCUS.tsv` has the offsets). The factory of abstract classes is
`rtti_NoFactory`. The id is the number that Core files use for the class. It is not a CRC32 of the name.

These slots are the same in every class that is made from `CoreObject`:

| Slot | Function | Slot | Function |
|---|---|---|---|
| +0x08 | `GetTypeInfo` | +0x30 | `SetNameString` |
| +0x0C | `CastTo` | +0x34 | `HasName` |
| +0x10 | `CastToConst` | +0x40 | `ReplaceObject(old, new)` in all fields |
| +0x14 | `GetClass` | +0x44 | `CollectObjects(list)`: all objects that the fields refer to |
| +0x18 | destructor | +0x48 | `GetParentLink`: {parent, first child, next sibling} |
| +0x1C | `Load(archive)` | +0x4C | `AddToWorld` |
| +0x24 | `DeepClone` | +0x50 | `RemoveFromWorld` |
| +0x28 | `Clone` | +0x2C | `GetNameString`; without a name, that of the class |

Classes further down add to that:

| Class | Slots |
|---|---|
| `WorldNode` | +0x54 `GetWorldMatrix`, +0x58 `SetWorldMatrix`, +0x5C `SetVisible`, +0x60 `OnTransformChanged` |
| `GeometryObject` | +0x64 `GetLocalBounds`, +0x68 `GetWorldBounds` |
| `Entity` | +0x6C `AddRenderEntries(view, list, light)`, +0x70 `DrawWithLight`, +0x74 and +0x78 bounds, +0x88 `RequestResources`, +0xF0 `UpdateAnimation(dt, mode)` |
| `AnimatedEntity` | +0x100 `UpdateInView` |
| `MeshResource` | +0x74 bounds, +0x7C `DrawEntry`, +0x80 `RequestResources`, +0x88 `DrawInstances`, +0x8C `DrawInstancesIndexed` |

The names of these slots describe what the code does. They are not the engine's own.

**Field types.** The type of a field is an object with a vtable of its own; there are 94. Functions are named `Prop<Type>_<Slot>`:

| Slot | Function | Slot | Function | Slot | Function |
|---|---|---|---|---|---|
| +0x08 | destructor | +0x2C | `SetDefault` | +0x50 | `GetElementPtr` |
| +0x0C | `Clone` | +0x30 | `Copy` | +0x54 | `SetElement` |
| +0x10 | `Equal` | +0x34 | `GetTargetClass` | +0x58 | `SetElementFromString` |
| +0x14 | `IsDefault` | +0x38 | `GetTag` | +0x5C | `SetObject` |
| +0x18 | `FromString` | +0x3C | `StoreDefault` | +0x60 | `Touch`: calls the setter |
| +0x1C | `ToString` | +0x40 | `LoadDefault` | +0x64 | `ReplaceObject` |
| +0x20 | `GetSize` | +0x44 | `SetAccessors` | +0x68 | `CollectObjects` |
| +0x24 | `Set` | +0x48 | `GetElementSize` | +0x6C | returns a constant; use not known |
| +0x28 | `Get` | +0x4C | `Resize` | +0x70 | `GetPlace` |

The tag has four letters: `FLOA`, `INT`, `BOOL`, `STR`, `RGBA`, `MPRJ` (4x4 matrix), `BBOX` and so on. In `CORE`, a high bit in
the second letter means a pointer, in the third a counted reference, and in the last a structure. A high bit in the first letter
means an array.

## Loading: archives and the resource manager

- **Core files** are chains of sections, one for each class, with nothing in between. `0xFFFFFFFF` ends the chain. A section lists
  its fields (name, tag, size and alignment) and then its objects. `CArchive_Open` (`0x00184D60`) creates each object with the
  factory and calls its `Load`.
- **Streams:** pixels and vertices are in a second file and are read when they are needed. The resource manager (`[0x00559170]`)
  keeps where each resource came from: a hash table leads from the resource to pairs of file number and offset.
- **When does something load?** Each frame, objects in view ask for what they need (`RequestResources`, `scene_RequestResource`).
  `resmgr_MarkInUse` marks it, and `resmgr_BuildLoadOrder` sorts the queue.
- **While something is missing**, `LodStaticMeshResource_FindLoadedLod` picks another level of detail.
- **The last level of detail of grass never loads:** drawing grass marks its meshes as in use, whether they are loaded or not, so
  they are never asked for.

## A frame

`CGame_RunFrame` (`0x001C0148`) does everything between two pictures:

1. **Clock:** the game counts steps of 1/60 s (seen in the US version). The float at `0x0055F0FC` has the time that animations
   follow.
2. **Updates** of all managers, then of sounds.
3. **For each player:** view and projection (`CGame_SetupPlayerView`), sky (`CGame_DrawSky`), level (`CGame_RenderWorldPass`),
   weapon (`player_RenderFirstPersonWeapon`, with its own field of view), effects on the picture (`post_Render`), HUD
   (`hud_Draw`).
4. **End:** `gfx_EndScene` closes the command buffer, and `gfx_KickFrame` sends it to VIF1. If the GPU is still busy, the vblank
   handler (`gfx_VsyncInterrupt`) sends it later.

The frame starts black. The depth is cleared between sky and level and before the weapon. There are two command buffers, and the
frame number at `0x0055A6AC` is also written into each mesh that is drawn.

## Meshes and their order

`SceneRenderer_CollectEntries` (`0x003A0D50`) asks the visible objects for render entries, 0x80 bytes each. Every mesh has a draw
order from 0 to 15 and a sort mode. `SceneRenderer_DrawEntries` goes through the orders, and in each of them draws

1. mode `Off`, by the 16-bit number at +0x12 of the mesh (the same for meshes with the same materials), then by address,
2. mode `FrontToBack`, by the distance from the camera to the middle of the box,
3. mode `BackToFront`, the same the other way round.

Equal meshes that follow each other are drawn together. The skies need the order most: up to 19 transparent layers have the same
centre.

**Distances.** Every distance at which something ends, fades or changes its level of detail is multiplied by the LOD scale,
`tan(75° / 2) / tan(fov / 2)` with the vertical field of view (`render_SetLodScaleFromFov`). With the normal 56.25° that is
1.4356. In menus and for the sky it is 1. The distance is the one to the closest point of the mesh's box (`math_BoxPointDistSq`).
Two things ignore the scale: how far away the wind moves grass, and the reflections with the mistake described under Materials.

**Culling.** A material is drawn from both sides if one of its layers covers everything behind it: operation `Write`, alpha 255,
no fade, no alpha test. The exception is a material with layers for both sides (`CMaterial_NeedsTwoSided`).

**Skinned meshes:** each vertex follows exactly one bone.

## Materials

A material is a list of layers, and each one is drawn over the result of the one before. `CMaterial_Setup` (`0x003416D0`) sets the
GS registers for up to four layers. `gfx_SelectVuPrograms` (`0x00153D28`) chooses the pieces of VU1 microcode for a layer, and
`vuprograms_SCUS.tsv` lists them.

- `C` is the colour in the frame buffer, and `D` its alpha.
- `S` is texture times light, at most 1.
- `A` is the source of the alpha, times the layer's alpha / 255, times the fade, times the alpha of the texture.

| Operation | New colour |
|---|---|
| `Write` | `S`, or a mix of `C` and `S` by `A` if the layer is transparent |
| `AlphaAdd` | a mix of `C` and `S` by `A` |
| `AlphaMul`, `MaskedWrite` | `C + S*A` |
| `AlphaMul2x`, `MaskedAdd` | `C - S*A` |
| `MaskedSub` | `C - C*A` |
| `AlphaSub`, `LayerBumpEmbossInv` | `C - C*A`, with the alpha of the texture inverted |
| `LayerBumpDot3`, `WriteMask`, `AlphaBlend`, `Mul2x`, `Glow`, `LayerBumpEmboss` | `C*A` |
| `LightMapColor` | `C`; the layer only writes `D` |
| `LightMapColor2x` | a mix of `C` and `S` by `D` |
| `LightMapIntensity`, `LightMapIntensity2x` | `C + S*D`, `C - S*D` |

The names are the engine's, and many do not fit what the operation does on this console: `MaskedAdd` subtracts, and
`LayerBumpDot3` holds baked light and no normals.

- **Fractions are cut off** after every multiplication, and no colour leaves 0 to 255, not even between two layers.
- **Textures with 24 bits** have alpha 0 (register `TEXA`, `gfx_SetFrameRegisters`). So 18 layers on the disc are never visible.
- **Reflections** use coordinates made for each vertex from the camera and the normal (`STQ_ENVY`, `STQ_REFLECTION`).
- **Animated textures** all start with the level: the frame is found from the clock at `0x0055F0FC` modulo the total duration.
- **Glow textures** (`Glow-8`) share one palette, which `post_LoadGlowPalette` makes from a file. Entries 0 to 127 are empty.
- **Fades** work in two ways. For each vertex, `ALPHA_FADE_RANGE` multiplies the alpha. For the whole mesh,
  `CMaterialLayer_IsInRange` leaves out a layer whose distances the box does not touch.
- **A mistake in the game:** the combined program for `LightMapIntensity` (`0x0040F520`) expects slopes and offsets of two lines,
  but gets the plain distances. So these reflections, on most floors and walls of metal and tiles, do not fade. A layer that
  should fade from 8 to 16 is complete up to 23 and gone at 24.
- **Fog** grows linearly with the distance, for each vertex. If a layer covers everything behind it, all layers are drawn without
  fog, and one layer of fog comes on top (`CMaterial_NeedsFogLayer`). Otherwise each layer has its own.

## Light

- **Zones:** `LightZone` objects are boxes with a priority and a list of lights. The middle of an object's box decides. The zone
  with the highest priority wins, and near its edge it is mixed with the next one. `RenderZone` objects work in the same way for
  the camera. They set fog and far plane; outside of them, the far plane is 80 and there is no fog.
- **Equal priorities:** a quicksort with random pivots makes the list (`0x004B1388`, `0x004B70B8`). Its random numbers always
  start with 0 and follow `seed = seed * 1664525 + 0x3C6EF35F`, so the result is the same each time.
- **Light on an object** is six colours, one for each direction along the axes. Each light adds
  `(ambient + diffuse * max(0, cosine)) * intensity`. A surface mixes the six by the squares of its normal's parts.
- **Normals** are never made one unit long. Static meshes have 5 bits for each part, `(n - 15.5) / 15.5`; skinned ones have signed
  bytes, `n / 127`.
- **Lights** of the type `DirectionalLight` shine along their own +Y.
- **Moving lights** (`DynamicOmniLight`: muzzle flashes, explosions) add
  `colour * intensity * (1 - d²/range²) * max(cosine, 0.1)` to the six colours (`CLightingManager_CullOmni`). On prelit meshes, the
  program `LIGHT_FAST_OMNI_PRELIT` adds the brightness of up to four of them to the alpha of the layer with the baked light.
- **Prelit meshes** skip the zones. What light they get instead, if a layer asks for it, is not known.

## Grass

`Grass_DrawTree` (`0x003EE6F8`) goes through a tree of boxes, and a clump takes 16 bytes. At most 1,500 clumps of an object are
drawn; the farthest boxes come first, so the closest clumps are the ones that are missing. The game's sine has 1,024 steps for a
full turn. The wind tilts a clump at *x*, *y* around X by `w * sin(x + 3y + t/2)` and around Y by `w * sin(5x + 7y + t/2 - 10)`,
where `w` is the field `Maximum Wind Angle` and *t* the clock.

## Characters

- **Poses:** `AnimController_FinishPose` (`0x001FF3A0`) makes a new pose only every few frames if a character is far away or not
  in view, and blends the last two in between. The byte at +0x68 of the controller says whether it is in view.
- **Heads:** a character has two. The one with expressions is drawn while it talks and is closer than 4.5.
- **Death:** the body is a new object, and the character stays in the list without being drawn.
- **Wheels:** `WheeledVehicle_AddRenderEntries` (`0x00238758`) draws one static mesh for each wheel. Its matrix is turn around X,
  then height along Z, then attachment, bone and vehicle.

## Shapes that are made in each frame

HUD, menus, particles, coronas, decals and talking faces all call `gfx_BeginVertices`, `gfx_ReserveVertices` and
`gfx_EndVertices`. Text writes its own GS packets (`font_DrawText`). Decals are drawn 1/16383 closer to the camera
(`gfx_SetDecalDepthOffset`). The scope of a rifle is a mesh that is drawn over the finished picture (`scope_Draw`).

## Effects on the picture

`post_Render` (`0x001EF640`) runs after the weapon and before the HUD, in this order:

1. **Glow** (`post_Glow`): the picture is made smaller, its brightness goes through a palette, and the result is added.
2. **Colour grade** (`post_ColorGrade`): the brightness looks up a colour in a palette of 256, which a `PostProcessPreset`
   describes with colours for shadows, middle tones and highlights. A part of each pixel is replaced by it.
3. **Heat vision** (`post_GlowWithPalette`): like the glow, with the brightness from before the grade.
4. **Last picture** (`post_BlendPreviousFrame`): a part of it is mixed in.
5. **Overlay** (`post_DrawOverlay`), then film grain (code).

The brightness is `(38 R + 75 G + 14 B) / 128`. Dialogs and the pause menu blur a copy of the picture with `post_BlurPicture`.

## Movies and loading screens

- All cutscenes of the story are movies. Scripts start them with `PlayMovie`.
- `CPssPlayer_Update` (`0x002DF080`) decodes every other frame. Its display list uploads the picture as 32 strips of 16 pixels.
- While a level loads, the game builds no frames. It draws the loading screen twice, and then `gfx_DrawLoadingBar` runs in each
  vertical blank and draws the bar straight into the picture. The stream's callback `lump_UpdateLoadProgress` sets its length.

## The PAL versions

`regions_SCUS.tsv` has 69 functions and variables in all three programs. The code is nearly the same. The distance between a US
and a PAL address is constant over long ranges and changes where a function has grown, so names can be carried over by comparing
instructions without their addresses.
