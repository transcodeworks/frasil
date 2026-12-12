# Changelog

## [0.3.0](https://github.com/transcodeworks/frasil/compare/v0.2.0...v0.3.0) (2026-12-12)


### ⚠ BREAKING CHANGES

* **crypto:** frasil-store's Table and TableValue gain the variants KeySet and KeySetWritten and become non_exhaustive.

### Features

* **client:** an edit too large for one unit is written in several units, in order and in one commit ([#95](https://github.com/transcodeworks/frasil/issues/95)) ([03dc03b](https://github.com/transcodeworks/frasil/commit/03dc03b6f837ee3cd5fa0437c72babe333538e59))
* **crypto:** a device binds a hash-based continuity key to its device ID in a key-set statement that replicas pin ([#90](https://github.com/transcodeworks/frasil/issues/90)) ([cadec4d](https://github.com/transcodeworks/frasil/commit/cadec4d6d3b58022b957a6afbec4529ae7244204))


### Bug fixes

* **browser:** a socket given up while it connects closes once open, and the reconnect test closes only space connections ([#99](https://github.com/transcodeworks/frasil/issues/99)) ([e5c76aa](https://github.com/transcodeworks/frasil/commit/e5c76aacc65e538370b93544e00cfbba6694f38a))
* **checkpoints:** units written while a peer has not acknowledged a checkpoint's cut are never MixedCut ([#108](https://github.com/transcodeworks/frasil/issues/108)) ([fc46749](https://github.com/transcodeworks/frasil/commit/fc467493e33b62ee97d4f92aafffa71c65d1b689))
* **deps:** serde 1.0.230, since 1.0.229 is yanked ([#100](https://github.com/transcodeworks/frasil/issues/100)) ([5338983](https://github.com/transcodeworks/frasil/commit/5338983379b60690594aa192d97952a665ec375d))
* **deps:** serde_json 1.0.157, for RUSTSEC-2026-0649 and RUSTSEC-2026-0650 ([#93](https://github.com/transcodeworks/frasil/issues/93)) ([cd9883b](https://github.com/transcodeworks/frasil/commit/cd9883bd2b713fea39bb2e846119674e32133558))
* **deps:** the crates that use loro hold loro's own crates at the versions loro 1.17.0 builds with ([#86](https://github.com/transcodeworks/frasil/issues/86)) ([a6a3d9f](https://github.com/transcodeworks/frasil/commit/a6a3d9f1c050cc258c47f2ce9bbf6111e4767288))
* **peers:** a skeleton cut waits on its administration connection until that peer holds its record object ([#105](https://github.com/transcodeworks/frasil/issues/105)) ([c74d330](https://github.com/transcodeworks/frasil/commit/c74d33042263c8bfa3ec89a951b69cc8caab5362))
* **peers:** an author uploads the record of its waiting checkpoint to each peer, whether or not the cut was acknowledged ([#107](https://github.com/transcodeworks/frasil/issues/107)) ([b10190e](https://github.com/transcodeworks/frasil/commit/b10190e41465f65bba81d91dea5ed669fa1dec43))
* **peers:** once a peer stores an event it refused for now, the events it held pending on it go again ([#88](https://github.com/transcodeworks/frasil/issues/88)) ([ae31a26](https://github.com/transcodeworks/frasil/commit/ae31a26510327a7b51892a9139ae442d6c73f1e2))
* **replica:** a newcomer's document loads its snapshot state, then every unit it holds, after a reopen too ([#96](https://github.com/transcodeworks/frasil/issues/96)) ([4f0a604](https://github.com/transcodeworks/frasil/commit/4f0a6047773007ad9d986da8bc731baa2882fe18))
* **sync:** an acknowledgement after the other side's Heads is not judged against them, so a newcomer's sync settles ([#97](https://github.com/transcodeworks/frasil/issues/97)) ([b10bdac](https://github.com/transcodeworks/frasil/commit/b10bdac07fd73f2ba38d85a4f7f482ea81573d11))
* **transport:** a device that detaches itself on its own removal closes at once, and only its remover waits ([#103](https://github.com/transcodeworks/frasil/issues/103)) ([4df8780](https://github.com/transcodeworks/frasil/commit/4df8780888f5546a4420f256e3343516a38e076a))
* **transport:** a member acknowledges a leaving device's removal before detaching it, whatever order its Admit comes in ([#106](https://github.com/transcodeworks/frasil/issues/106)) ([c230599](https://github.com/transcodeworks/frasil/commit/c23059909703de656fbcb7fb585b0631305da39f))
* **transport:** a member hands a removed device its removal before it detaches it, whatever order notices are taken in ([#104](https://github.com/transcodeworks/frasil/issues/104)) ([0698ad6](https://github.com/transcodeworks/frasil/commit/0698ad6ad75b331fdd0cb6dd15db68c0fdb545f2))
* **transport:** a member serving catch-up serves by ID any parent of an event it served on the session ([#87](https://github.com/transcodeworks/frasil/issues/87)) ([96e7002](https://github.com/transcodeworks/frasil/commit/96e7002c74512a8e6f52373d130f3691001cbb0b))
* **transport:** a space forgotten while its attach starts detaches that attach alone, and the connection carries on ([#101](https://github.com/transcodeworks/frasil/issues/101)) ([fc970eb](https://github.com/transcodeworks/frasil/commit/fc970eb4e27ef8e6a49377c07b066e1e98382c57))
* **transport:** an end closing a member connection with done first reads what the other end hands over and answers it ([#94](https://github.com/transcodeworks/frasil/issues/94)) ([cb04419](https://github.com/transcodeworks/frasil/commit/cb04419e5f3472fad86440da8f219abc04376a9c))
* **transport:** an item handed over a member connection just before it closes reaches the other device ([#91](https://github.com/transcodeworks/frasil/issues/91)) ([dd8d294](https://github.com/transcodeworks/frasil/commit/dd8d294386eb4e6742d7cc44fb8bca5dd36f3488))


### Specification

* **transport:** a browser's connections carry its origin's cookies, and a gateway before a peer removes them ([#110](https://github.com/transcodeworks/frasil/issues/110)) ([497b44c](https://github.com/transcodeworks/frasil/commit/497b44c2bcc5a5cab61d579fdfc3eedaa59ba158))

## [0.2.0](https://github.com/transcodeworks/frasil/compare/v0.1.0...v0.2.0) (2026-12-04)


### ⚠ BREAKING CHANGES

* **admission:** the native bindings' `WelcomeListener` gains `declined_elsewhere(space)` (`declinedElsewhere(space:)` in Swift, `declinedElsewhere(space)` in Kotlin), which every implementation must provide; the browser package's `Event` union gains `WelcomeDeclinedElsewhereEvent`.
* **admission:** the native bindings' WelcomeListener gains decline_confirmed and decline_unconfirmed, which every implementation must provide; the Rust Event enum, which is non-exhaustive, gains two variants.
* **admission:** a member leaves with no administrator connected and is told when its leave is acted on ([#80](https://github.com/transcodeworks/frasil/issues/80))
* **admission:** a leaver keeps its leave request for every peer of the space, and one with no way to send is refused ([#79](https://github.com/transcodeworks/frasil/issues/79))
* **admission:** a person and an administrator leave by request, and a waiting request is checked again when it comes due ([#77](https://github.com/transcodeworks/frasil/issues/77))
* **admission:** a welcome over a member connection is checked before its space is kept, and a forgotten space stays forgotten until it is granted again ([#58](https://github.com/transcodeworks/frasil/issues/58))
* **admission:** a device batch-admitted through a peer is granted with via none in each space, and keeps its own via in the known space ([#53](https://github.com/transcodeworks/frasil/issues/53))
* **admission:** a waiting welcome is deposited at a peer four times at most, ends once its newcomer signs after the grant, and 4,096 wait ([#50](https://github.com/transcodeworks/frasil/issues/50))
* **admission:** an administrator admits a direct device member of another space with no code and no peer, and a waiting welcome is kept at rest ([#47](https://github.com/transcodeworks/frasil/issues/47))
* **sync:** a member announces each blob that becomes whole at it, answers ObjectMissing for one it no longer holds, and a read no member will serve ends at once ([#48](https://github.com/transcodeworks/frasil/issues/48))
* **bindings:** Swift and Kotlin read a blob that is not whole here through a reader, and say what the device keeps of its blobs ([#45](https://github.com/transcodeworks/frasil/issues/45))
* **sync:** a blob dropped or evicted is asked again of the member that announced it ([#43](https://github.com/transcodeworks/frasil/issues/43))
* **relay:** an open peer with libraries on names its open library, and does not start without one ([#37](https://github.com/transcodeworks/frasil/issues/37))
* **blobs:** a reader gives any range of a blob that is not whole here, as its chunks arrive and open ([#36](https://github.com/transcodeworks/frasil/issues/36))
* **blobs:** a blob is kept, cached or absent, and a read fetches it into a cache with a budget ([#35](https://github.com/transcodeworks/frasil/issues/35))
* **objects:** fetch any chunks of an object, on tasks beside the connection ([#33](https://github.com/transcodeworks/frasil/issues/33))

### Features

* **admission:** a held welcome is declined by leave requests the device carries for 30 days until they are acknowledged ([#81](https://github.com/transcodeworks/frasil/issues/81)) ([40cf2d9](https://github.com/transcodeworks/frasil/commit/40cf2d99376ae3d8de4094926947e20e371762c9))
* **admission:** a member leaves with no administrator connected and is told when its leave is acted on ([#80](https://github.com/transcodeworks/frasil/issues/80)) ([8da8de4](https://github.com/transcodeworks/frasil/commit/8da8de4b7a95fa53ea0a1cf3a2f3a10509f927e6))
* **admission:** a person and an administrator leave by request, and a waiting request is checked again when it comes due ([#77](https://github.com/transcodeworks/frasil/issues/77)) ([39b3990](https://github.com/transcodeworks/frasil/commit/39b3990d2ef65ca0c5ec2bb7be33a100a01ff5db))
* **admission:** a space one device of the person declines stops being held on the person's other devices as they sync ([#83](https://github.com/transcodeworks/frasil/issues/83)) ([48cf53e](https://github.com/transcodeworks/frasil/commit/48cf53ee626410da8a0e71b1ed2d28ce897ba6b1))
* **admission:** an administering device acts on a leave request in every build ([#76](https://github.com/transcodeworks/frasil/issues/76)) ([8040683](https://github.com/transcodeworks/frasil/commit/8040683d0fe23eedc198dd8777747b3a5ea7a76c))
* **admission:** an administrator admits a direct device member of another space with no code and no peer, and a waiting welcome is kept at rest ([#47](https://github.com/transcodeworks/frasil/issues/47)) ([09c9de7](https://github.com/transcodeworks/frasil/commit/09c9de76aee7e4279011bebdc9863b2e9c06abc9))
* **admission:** an application answers for the spaces its user is welcomed to ([#72](https://github.com/transcodeworks/frasil/issues/72)) ([10834d8](https://github.com/transcodeworks/frasil/commit/10834d8e26025a47c0e946d51c3f1dd8fa830f4c))
* **admission:** an application cancels one nearby invitation ([#55](https://github.com/transcodeworks/frasil/issues/55)) ([b918be7](https://github.com/transcodeworks/frasil/commit/b918be7ee043dcbf809b542b93d820ed14b05a86))
* **bindings:** Swift and Kotlin admit a device into a space over a nearby connection, and can abandon an admission ([#39](https://github.com/transcodeworks/frasil/issues/39)) ([5709bc8](https://github.com/transcodeworks/frasil/commit/5709bc8e99173000ea78337c6b46ebd3f892347c))
* **bindings:** Swift and Kotlin read a blob that is not whole here through a reader, and say what the device keeps of its blobs ([#45](https://github.com/transcodeworks/frasil/issues/45)) ([300bff1](https://github.com/transcodeworks/frasil/commit/300bff109aa6f1255d43ff117e785575a505f33e))
* **blobs:** a blob is kept, cached or absent, and a read fetches it into a cache with a budget ([#35](https://github.com/transcodeworks/frasil/issues/35)) ([d79f174](https://github.com/transcodeworks/frasil/commit/d79f174d67b7d871e120ba4efd4f11ffdf831850))
* **blobs:** a reader gives any range of a blob that is not whole here, as its chunks arrive and open ([#36](https://github.com/transcodeworks/frasil/issues/36)) ([5d93897](https://github.com/transcodeworks/frasil/commit/5d93897a79017129908269db6f7af9688a8277c5))
* **blobs:** a store with no room for a chunk makes the cache give way, and the read goes on through memory ([#41](https://github.com/transcodeworks/frasil/issues/41)) ([4306db0](https://github.com/transcodeworks/frasil/commit/4306db04afb0e16a11727b77b0ab933f5bbfe8cd))
* **blobs:** put, upload and read large objects a few chunks at a time ([#29](https://github.com/transcodeworks/frasil/issues/29)) ([3b64a4c](https://github.com/transcodeworks/frasil/commit/3b64a4c7fbc3e20c3902c757fe006c6af4c1ddd2))
* Frasil, protocol 1 ([57a8fee](https://github.com/transcodeworks/frasil/commit/57a8feef61027b887597f892c15cb2213ae477ce))
* **guests:** a guest is admitted with history when the application asks ([#61](https://github.com/transcodeworks/frasil/issues/61)) ([8c56d2b](https://github.com/transcodeworks/frasil/commit/8c56d2b156a1042323ff88e2fc4b2aa19eac31eb))
* **objects:** fetch any chunks of an object, on tasks beside the connection ([#33](https://github.com/transcodeworks/frasil/issues/33)) ([331f087](https://github.com/transcodeworks/frasil/commit/331f0877c17d42d79d9a4eeb8cfe77f3efd756d2))
* **sync:** a member announces each blob that becomes whole at it, answers ObjectMissing for one it no longer holds, and a read no member will serve ends at once ([#48](https://github.com/transcodeworks/frasil/issues/48)) ([49b183b](https://github.com/transcodeworks/frasil/commit/49b183be87ce553f7f5eacc4a45a51f47ea59f54))
* **unhosted-spaces:** a space no always-on peer ever hosts, kept off every peer by its members' clients ([#66](https://github.com/transcodeworks/frasil/issues/66)) ([6babdaf](https://github.com/transcodeworks/frasil/commit/6babdafde7af60fa9ccd1314ca800f871385c257))
* **wasm:** a browser reads blobs it does not hold, keeps its cache within the browser's quota, and plays them in media elements ([#44](https://github.com/transcodeworks/frasil/issues/44)) ([0163bea](https://github.com/transcodeworks/frasil/commit/0163bea827fa09ea784a893bda1affe5b1290ed6))


### Bug fixes

* **admission:** a device batch-admitted through a peer is granted with via none in each space, and keeps its own via in the known space ([#53](https://github.com/transcodeworks/frasil/issues/53)) ([467a67a](https://github.com/transcodeworks/frasil/commit/467a67a7dae605d0418886edf3a7d96a892d724a))
* **admission:** a device whose grant by code it never took is admitted again, by a removal and a new grant ([#57](https://github.com/transcodeworks/frasil/issues/57)) ([7bdb3f0](https://github.com/transcodeworks/frasil/commit/7bdb3f00b70c9ade85069abd2b9f4ee13aa8d283))
* **admission:** a leave request whose signer's keys arrive later is kept through a flood of unverifiable ones, within a bound for each space and in time ([#78](https://github.com/transcodeworks/frasil/issues/78)) ([5da8952](https://github.com/transcodeworks/frasil/commit/5da8952ee7f0516388bcb50e51257c0d89cc3056))
* **admission:** a leaver keeps its leave request for every peer of the space, and one with no way to send is refused ([#79](https://github.com/transcodeworks/frasil/issues/79)) ([f16f5f6](https://github.com/transcodeworks/frasil/commit/f16f5f6c61b7a59337445f0ac064ceb4f1ed17c6))
* **admission:** a waiting welcome is deposited at a peer four times at most, ends once its newcomer signs after the grant, and 4,096 wait ([#50](https://github.com/transcodeworks/frasil/issues/50)) ([db897ea](https://github.com/transcodeworks/frasil/commit/db897eac74c6f6e77ab84c4c6847f40f61fffaf0))
* **admission:** a welcome over a member connection is checked before its space is kept, and a forgotten space stays forgotten until it is granted again ([#58](https://github.com/transcodeworks/frasil/issues/58)) ([f26c208](https://github.com/transcodeworks/frasil/commit/f26c208a241893b9ec68d6885fa99745e7433da3))
* **admission:** a welcome taken over a member connection counts as being checked in the step that follows its space ([#68](https://github.com/transcodeworks/frasil/issues/68)) ([d3f165f](https://github.com/transcodeworks/frasil/commit/d3f165ff007d2d3031119df3eb0ece6662a3ccda))
* **admission:** each side of an exchange by code reads the other's Cancel while its person compares, and an approver removes a grant cancelled after the Result ([#64](https://github.com/transcodeworks/frasil/issues/64)) ([2cfefe2](https://github.com/transcodeworks/frasil/commit/2cfefe2db3b340412ddd1b57f20455337243b59a))
* **at-rest:** allow a restored device to finish creating a new space ([#27](https://github.com/transcodeworks/frasil/issues/27)) ([06f9b91](https://github.com/transcodeworks/frasil/commit/06f9b91a15db4f361b5308a5d685cb3180205731)), closes [#26](https://github.com/transcodeworks/frasil/issues/26)
* **blobs:** drop_local is not refused on account of a read that has returned, and waits for parts still being written ([#49](https://github.com/transcodeworks/frasil/issues/49)) ([8a34082](https://github.com/transcodeworks/frasil/commit/8a340828eb4edd8a26b17bcbdd97fded20de886a))
* **cluster:** a node answers for a shard it took up only once it read the shared state again, whole ([#71](https://github.com/transcodeworks/frasil/issues/71)) ([627c0f1](https://github.com/transcodeworks/frasil/commit/627c0f16757649be5581b4298bdbebb26e1b1350))
* **cluster:** a present the new owner refuses busy is made again before a gateway moves a connection there ([#70](https://github.com/transcodeworks/frasil/issues/70)) ([6d966aa](https://github.com/transcodeworks/frasil/commit/6d966aae00ff00b64a5efb61a020684fd8f58497))
* **ephemeral:** a member connection sends its live slots once both sides have admitted ([#11](https://github.com/transcodeworks/frasil/issues/11)) ([ff7f17f](https://github.com/transcodeworks/frasil/commit/ff7f17f2ed7d4d885767ff29035537c016ae495a))
* **media:** a request for a URL no server of its page minted is answered once the page's servers are known ([#59](https://github.com/transcodeworks/frasil/issues/59)) ([3ef611c](https://github.com/transcodeworks/frasil/commit/3ef611c374db7008c3092d7e32015da8c9f2586d))
* **member:** a reconnecting dial whose lead space the other side does not hold dials again without it ([#56](https://github.com/transcodeworks/frasil/issues/56)) ([cf1055d](https://github.com/transcodeworks/frasil/commit/cf1055d5b432bdace7440c7c9cd515189b5ead42))
* **member:** two devices sync every space they share on a local network, not only the four announced ([#38](https://github.com/transcodeworks/frasil/issues/38)) ([afd72b0](https://github.com/transcodeworks/frasil/commit/afd72b08ebf27ddb7d41c4c1bde4536fd6010cc7))
* **peers:** a device sends an event again when a peer refuses it busy ([#69](https://github.com/transcodeworks/frasil/issues/69)) ([f0ad985](https://github.com/transcodeworks/frasil/commit/f0ad985aa1130c6a95a3232fdff02783d6793f1c))
* reduce client stack use in debug builds ([#17](https://github.com/transcodeworks/frasil/issues/17)) ([5546c9e](https://github.com/transcodeworks/frasil/commit/5546c9eef0ec5b619b53a9dec8d4abc6aec8ac26))
* **relay:** an open peer with libraries on names its open library, and does not start without one ([#37](https://github.com/transcodeworks/frasil/issues/37)) ([f74a9fc](https://github.com/transcodeworks/frasil/commit/f74a9fc51629a6c6ecaaaf060707a9c4ab8c0196))
* **release:** a release raises the frasil version that frasil-testkit and frasil-uniffi require ([#85](https://github.com/transcodeworks/frasil/issues/85)) ([53b36f3](https://github.com/transcodeworks/frasil/commit/53b36f32c05be06eda91508429144d6f71bd240c))
* **sync:** a blob dropped or evicted is asked again of the member that announced it ([#43](https://github.com/transcodeworks/frasil/issues/43)) ([7bf3dc9](https://github.com/transcodeworks/frasil/commit/7bf3dc9f2af0f82c108fa22cb28e115e9fd78b4e))
* **sync:** a member that holds the heads another sends acknowledges them, once both admitted each other and its snapshot is confirmed ([#65](https://github.com/transcodeworks/frasil/issues/65)) ([05feaf4](https://github.com/transcodeworks/frasil/commit/05feaf4d332087b00a9cdafbf09d543b2f14f813))


### Documentation

* **release:** RELEASING.md says how a commit footer sets a release's version ([#84](https://github.com/transcodeworks/frasil/issues/84)) ([8593553](https://github.com/transcodeworks/frasil/commit/85935535ee788c928b5108b033b9e6823c1e706e))

## Changelog

Changes to the `frasil` crate's public API and to `@frasil/client` that an
application may need to act on.
