# Changelog

## [0.3.0](https://github.com/transcodeworks/frasil/compare/v0.2.0...v0.3.0) (2026-12-26)


### ⚠ BREAKING CHANGES

* **admission:** outside a carve-out, Space::invite, Space::invite_link, Space::admit, Space::invite_guest and Space::admit_guest with Guest::new terms, the browser package's space.admit, space.admitAdministrator and space.inviteLink without a history, and the native bindings' Space.invite now admit with history: the newcomer receives the space's earlier keys and reads what it held before. Inside a carve-out their default is unchanged, from now on. Engine::grant_guest with Preset::new, pairing::default_offer and the browser package's advanced.grantGuest without a history, which do not look at the space, grant with history in every space. A caller that wants the old behaviour asks for from now on explicitly.
* **crypto:** frasil-store's Table and TableValue gain the variants KeySet and KeySetWritten and become non_exhaustive.

### Features

* **client:** an edit too large for one unit is written in several units, in order and in one commit ([#95](https://github.com/transcodeworks/frasil/issues/95)) ([03dc03b](https://github.com/transcodeworks/frasil/commit/03dc03b6f837ee3cd5fa0437c72babe333538e59))
* **crypto:** a device binds a hash-based continuity key to its device ID in a key-set statement that replicas pin ([#90](https://github.com/transcodeworks/frasil/issues/90)) ([cadec4d](https://github.com/transcodeworks/frasil/commit/cadec4d6d3b58022b957a6afbec4529ae7244204))
* **units:** a device takes a granted space's events from a copy ([#171](https://github.com/transcodeworks/frasil/issues/171)) ([08b14cc](https://github.com/transcodeworks/frasil/commit/08b14cc4f1311435b02368e7f4e59449fdbc4972))
* **units:** report when a space is going to need a later version ([#137](https://github.com/transcodeworks/frasil/issues/137)) ([0c6c506](https://github.com/transcodeworks/frasil/commit/0c6c50628aa1093dbaa5f36899f5e82424b4d98a))
* **units:** the format of granted-roster copies ([#143](https://github.com/transcodeworks/frasil/issues/143)) ([5874378](https://github.com/transcodeworks/frasil/commit/5874378cf1809634437c09f168593d2045b9c948))


### Bug fixes

* **admission:** a newcomer is admitted with history unless the administrator asks for from now on ([#115](https://github.com/transcodeworks/frasil/issues/115)) ([c76c9c2](https://github.com/transcodeworks/frasil/commit/c76c9c2b757aa4e220e5c919bcd4b88cfa8a493d))
* **admission:** a newcomer reached through a granted space reads and writes there once a member answers its ask ([#152](https://github.com/transcodeworks/frasil/issues/152)) ([2bc4734](https://github.com/transcodeworks/frasil/commit/2bc4734af27059289e4753963158f96cb153bb72))
* **admission:** a no read before the Result is sent ends the invitation with AlreadyListed ([#178](https://github.com/transcodeworks/frasil/issues/178)) ([d3e09a7](https://github.com/transcodeworks/frasil/commit/d3e09a7fe2f9eb89aa32bbe3c3eb763162421a33))
* **browser:** a socket given up while it connects closes once open, and the reconnect test closes only space connections ([#99](https://github.com/transcodeworks/frasil/issues/99)) ([e5c76aa](https://github.com/transcodeworks/frasil/commit/e5c76aacc65e538370b93544e00cfbba6694f38a))
* **checkpoints:** a checkpoint's verdict is taken as known only under the inputs it was reached under ([#116](https://github.com/transcodeworks/frasil/issues/116)) ([475d895](https://github.com/transcodeworks/frasil/commit/475d895dc9f38ece605054f4033bf7ed4baa6d9c))
* **checkpoints:** a compacted document reads whole after opening again in a space with a checkpoint ([#142](https://github.com/transcodeworks/frasil/issues/142)) ([a671151](https://github.com/transcodeworks/frasil/commit/a671151bcab96bc3fefee391a06dec67894db3a5))
* **checkpoints:** a device opened again after forgetting under a second checkpoint reads what it kept ([#166](https://github.com/transcodeworks/frasil/issues/166)) ([fe2a916](https://github.com/transcodeworks/frasil/commit/fe2a9167215393931d58fd3ac4291bce385bf8f1))
* **checkpoints:** a device that forgets again keeps what it dropped before ([#163](https://github.com/transcodeworks/frasil/issues/163)) ([273b9ce](https://github.com/transcodeworks/frasil/commit/273b9ce5cdae3a151a791ded950c2eeb555a60fb))
* **checkpoints:** a late or refused unit in a restricted space is re-submitted ([#209](https://github.com/transcodeworks/frasil/issues/209)) ([416045c](https://github.com/transcodeworks/frasil/commit/416045ce53484a5b8828768cd380c24a2d182610))
* **checkpoints:** a member removed while the first checkpoint waits for votes leaves the levels and the keys before it takes effect ([#140](https://github.com/transcodeworks/frasil/issues/140)) ([92b436b](https://github.com/transcodeworks/frasil/commit/92b436bc7eab3528bdd9366414a8c1eb31bd8320))
* **checkpoints:** a newcomer keeps only the handed envelopes its checkpoint's cuts reach ([#185](https://github.com/transcodeworks/frasil/issues/185)) ([98cae6c](https://github.com/transcodeworks/frasil/commit/98cae6c83208e737cd37a4a40d6194079d9ab459))
* **checkpoints:** a parent a newcomer holds as a stub follows the checkpoint by its cuts ([#133](https://github.com/transcodeworks/frasil/issues/133)) ([839eff6](https://github.com/transcodeworks/frasil/commit/839eff6bdb552e32b51323d12070487ae389f18d))
* **checkpoints:** a space's own checkpoint keeps the principals and answers it carries ([#156](https://github.com/transcodeworks/frasil/issues/156)) ([30bb162](https://github.com/transcodeworks/frasil/commit/30bb162b12a484a7534aeb15fd4736fa51a3a0dc))
* **checkpoints:** a unit after a held event past a checkpoint is not applied ([#154](https://github.com/transcodeworks/frasil/issues/154)) ([a3c81aa](https://github.com/transcodeworks/frasil/commit/a3c81aa0607d03d6cbd25f4dc2bf6dfcefe15a1a))
* **checkpoints:** a vote that follows its author's own checkpoint counts after forgetting ([#181](https://github.com/transcodeworks/frasil/issues/181)) ([259c607](https://github.com/transcodeworks/frasil/commit/259c60731666f4e03bf6f104dcdae42df65fdbe7))
* **checkpoints:** an administrator that forgot proposes the next checkpoint ([#173](https://github.com/transcodeworks/frasil/issues/173)) ([cd8414b](https://github.com/transcodeworks/frasil/commit/cd8414bc679b9695641ac7a55aaf25a23cf91ab9))
* **checkpoints:** the checkpoint policy can be given when a device opens ([#168](https://github.com/transcodeworks/frasil/issues/168)) ([bbb3cd7](https://github.com/transcodeworks/frasil/commit/bbb3cd76983f3d890df8fdcd5c35064255279f04))
* **checkpoints:** units of a forgotten past that come back leave documents whole ([#147](https://github.com/transcodeworks/frasil/issues/147)) ([4dd6ced](https://github.com/transcodeworks/frasil/commit/4dd6ced19f662d8e263668df1afed69b404da752))
* **checkpoints:** units written while a peer has not acknowledged a checkpoint's cut are never MixedCut ([#108](https://github.com/transcodeworks/frasil/issues/108)) ([fc46749](https://github.com/transcodeworks/frasil/commit/fc467493e33b62ee97d4f92aafffa71c65d1b689))
* **compaction:** a device that kept part of a cover reads the stream whole after opening again or syncing ([#129](https://github.com/transcodeworks/frasil/issues/129)) ([ed35125](https://github.com/transcodeworks/frasil/commit/ed3512590859f4ca55c0467cef2fb53fc2b25f29))
* **deps:** serde 1.0.230, since 1.0.229 is yanked ([#100](https://github.com/transcodeworks/frasil/issues/100)) ([5338983](https://github.com/transcodeworks/frasil/commit/5338983379b60690594aa192d97952a665ec375d))
* **deps:** serde_json 1.0.157, for RUSTSEC-2026-0649 and RUSTSEC-2026-0650 ([#93](https://github.com/transcodeworks/frasil/issues/93)) ([cd9883b](https://github.com/transcodeworks/frasil/commit/cd9883bd2b713fea39bb2e846119674e32133558))
* **deps:** the crates that use loro hold loro's own crates at the versions loro 1.17.0 builds with ([#86](https://github.com/transcodeworks/frasil/issues/86)) ([a6a3d9f](https://github.com/transcodeworks/frasil/commit/a6a3d9f1c050cc258c47f2ce9bbf6111e4767288))
* **events:** an event whose signature half fails gives way to the event its author signed ([#183](https://github.com/transcodeworks/frasil/issues/183)) ([17a29a9](https://github.com/transcodeworks/frasil/commit/17a29a99afdcc2c5ffb017c5b5fa21da864fbe1d))
* **events:** report a space that needs a later version whenever it comes to need one ([#131](https://github.com/transcodeworks/frasil/issues/131)) ([88c40a4](https://github.com/transcodeworks/frasil/commit/88c40a49abc9536819c2a2294324653d7bd6c95a))
* **keys:** a granted team's grant state of several rotations is collapsed and answered once ([#132](https://github.com/transcodeworks/frasil/issues/132)) ([8973a0d](https://github.com/transcodeworks/frasil/commit/8973a0da6749bd010a5ce627d012eb32eb06c702))
* **keys:** a granting space rotates in answer to a checkpoint of the team it grants ([#139](https://github.com/transcodeworks/frasil/issues/139)) ([f6a7c5a](https://github.com/transcodeworks/frasil/commit/f6a7c5a2afdca8df33540760981403942a95227e))
* **keys:** a member granted "with history" after a checkpoint is handed the states before it ([#175](https://github.com/transcodeworks/frasil/issues/175)) ([fe3607f](https://github.com/transcodeworks/frasil/commit/fe3607f10a096a3166da7c5654cdb60f6899e28f))
* **keys:** a member of the record is handed the states before the checkpoint that its past entitled it to ([#186](https://github.com/transcodeworks/frasil/issues/186)) ([18f1211](https://github.com/transcodeworks/frasil/commit/18f12117c5f13031effa8073d75c5ca45ecc7d5a))
* **keys:** a newcomer admitted with history receives the keys a merge or a break keeps from it ([#113](https://github.com/transcodeworks/frasil/issues/113)) ([922efde](https://github.com/transcodeworks/frasil/commit/922efdecbfc0893e3faa8a7527606e1ab7e302f2))
* **keys:** a newcomer with history reads on after a key change crossed its admission ([#114](https://github.com/transcodeworks/frasil/issues/114)) ([a4df093](https://github.com/transcodeworks/frasil/commit/a4df0934dd4a156c1df4c9ad6ff357ff79402dfe))
* **keys:** a principal is out of force while a named space event waits to be judged ([#148](https://github.com/transcodeworks/frasil/issues/148)) ([f299cf5](https://github.com/transcodeworks/frasil/commit/f299cf528bfc4bbf775bf1ac8d893af0e17370e8))
* **keys:** a refresh takes a held key of several rotations once, and runs until it settles ([#130](https://github.com/transcodeworks/frasil/issues/130)) ([9f76cda](https://github.com/transcodeworks/frasil/commit/9f76cdaec7c2b20be2fd97310439fe43409be77d))
* **keys:** a revocation by a list the view does not name is answered and holds back no writing ([#202](https://github.com/transcodeworks/frasil/issues/202)) ([6811ebb](https://github.com/transcodeworks/frasil/commit/6811ebb201e879634107c6ada4c788e448df3e43))
* **keys:** a space holds and answers for a device that left further down the chain ([#172](https://github.com/transcodeworks/frasil/issues/172)) ([84bb24d](https://github.com/transcodeworks/frasil/commit/84bb24de58dc98bf52e450552f5d7648cb3d57aa))
* **keys:** a space that grants another is judged on that space's current state, whatever the order of their IDs ([#158](https://github.com/transcodeworks/frasil/issues/158)) ([ec76ffb](https://github.com/transcodeworks/frasil/commit/ec76ffb731dceb58f80af0987719daaed155f21a))
* **keys:** a space that waits on the space it grants is not healed meanwhile ([#170](https://github.com/transcodeworks/frasil/issues/170)) ([ca801d7](https://github.com/transcodeworks/frasil/commit/ca801d772ec44d78ba8b0209408fac19be122cd1))
* **keys:** a top-up owed when a checkpoint takes effect is handed after it ([#184](https://github.com/transcodeworks/frasil/issues/184)) ([afc14fe](https://github.com/transcodeworks/frasil/commit/afc14fefe1e424eaf08f6af71f29efdda63747ad))
* **keys:** a writer hands the body key of a space event under a state no delivery reaches ([#138](https://github.com/transcodeworks/frasil/issues/138)) ([d2260a3](https://github.com/transcodeworks/frasil/commit/d2260a3e52c61697e73fbd2fcfe21bda0b43f745))
* **keys:** hand out no keys while an administrator's space event waits to be judged ([#135](https://github.com/transcodeworks/frasil/issues/135)) ([717bd89](https://github.com/transcodeworks/frasil/commit/717bd8957a9482077270a1e2dd2a967e2acc5182))
* **keys:** heal a space whose state a space wrap sealed to a principal it does not hold ([#161](https://github.com/transcodeworks/frasil/issues/161)) ([4697688](https://github.com/transcodeworks/frasil/commit/4697688522017107c3c8b4f387dde7d3f3e8f650))
* **keys:** no notice of a granted space while a named event of it is unjudged ([#157](https://github.com/transcodeworks/frasil/issues/157)) ([3e82a18](https://github.com/transcodeworks/frasil/commit/3e82a187bf59f81efb4583de689259d51ca44b50))
* **keys:** spaces that grant each other settle after a change in either ([#155](https://github.com/transcodeworks/frasil/issues/155)) ([88b7b09](https://github.com/transcodeworks/frasil/commit/88b7b094a4d262845986491e5c6561d053711bf1))
* **keys:** the answer to a granted space after a key change that sealed nothing to it ([#149](https://github.com/transcodeworks/frasil/issues/149)) ([ff3e952](https://github.com/transcodeworks/frasil/commit/ff3e9520a1af6e3ba4502b1dc91aaafd197b5fcb))
* **pairing:** a no read before the Result is sent removes the grant ([#179](https://github.com/transcodeworks/frasil/issues/179)) ([df7ba45](https://github.com/transcodeworks/frasil/commit/df7ba45c64727c3f6e7c501cfdecc050bdca4116))
* **partial:** a device hands out no keys as though a removal it placed had not happened ([#126](https://github.com/transcodeworks/frasil/issues/126)) ([f3ee83f](https://github.com/transcodeworks/frasil/commit/f3ee83f7e49371d5483f1813e206fdfb9ce2d1df))
* **peer:** a device closes the WebSocket of a connection it is done with ([#120](https://github.com/transcodeworks/frasil/issues/120)) ([3469df9](https://github.com/transcodeworks/frasil/commit/3469df99bf305d2f4d97f5fb9b30619a842befd5))
* **peer:** a refused administration connection ends at once and its retry is paced ([#144](https://github.com/transcodeworks/frasil/issues/144)) ([4a56a76](https://github.com/transcodeworks/frasil/commit/4a56a76a5eb0e651093d4caf896992681cd4aa05))
* **peers:** a claim signed while a present awaits its answer reaches the peer ([#123](https://github.com/transcodeworks/frasil/issues/123)) ([35c8a00](https://github.com/transcodeworks/frasil/commit/35c8a003002f153b34e40ff18b4bc8c85b12a64c))
* **peers:** a device offers its outbox again when reading is granted after storing ([#167](https://github.com/transcodeworks/frasil/issues/167)) ([3da1be3](https://github.com/transcodeworks/frasil/commit/3da1be306736cf917620b30833bc71ac3daf2535))
* **peers:** a skeleton cut waits on its administration connection until that peer holds its record object ([#105](https://github.com/transcodeworks/frasil/issues/105)) ([c74d330](https://github.com/transcodeworks/frasil/commit/c74d33042263c8bfa3ec89a951b69cc8caab5362))
* **peers:** an author uploads the record of its waiting checkpoint to each peer, whether or not the cut was acknowledged ([#107](https://github.com/transcodeworks/frasil/issues/107)) ([b10190e](https://github.com/transcodeworks/frasil/commit/b10190e41465f65bba81d91dea5ed669fa1dec43))
* **peers:** once a peer stores an event it refused for now, the events it held pending on it go again ([#88](https://github.com/transcodeworks/frasil/issues/88)) ([ae31a26](https://github.com/transcodeworks/frasil/commit/ae31a26510327a7b51892a9139ae442d6c73f1e2))
* **relay:** a pseudonym's newer administration connection takes its older ones' place ([#124](https://github.com/transcodeworks/frasil/issues/124)) ([7562ebb](https://github.com/transcodeworks/frasil/commit/7562ebb09b0401e70f491fc0a4b66b0f94bb392c))
* **relay:** count only refused and repeated presents toward the rate of refusals ([#125](https://github.com/transcodeworks/frasil/issues/125)) ([d960444](https://github.com/transcodeworks/frasil/commit/d9604444d4d978439ad3f38464cd9e2efbef46d8))
* **replica:** a newcomer's document loads its snapshot state, then every unit it holds, after a reopen too ([#96](https://github.com/transcodeworks/frasil/issues/96)) ([4f0a604](https://github.com/transcodeworks/frasil/commit/4f0a6047773007ad9d986da8bc731baa2882fe18))
* **replica:** text written between two checkpoints stays once the second takes effect ([#117](https://github.com/transcodeworks/frasil/issues/117)) ([de554dc](https://github.com/transcodeworks/frasil/commit/de554dc1c5ccde331f257a6d5cb834735b2ae133))
* **roster:** a device signs no grant of a space that closes a cycle or passes the depth in its own view ([#160](https://github.com/transcodeworks/frasil/issues/160)) ([b774fe1](https://github.com/transcodeworks/frasil/commit/b774fe1f672aa41771c1f0b8724f377d61cb0a4d))
* **roster:** the client signs no grant of a member its roster holds, nor one of a space at a break without break ([#165](https://github.com/transcodeworks/frasil/issues/165)) ([a4d54b9](https://github.com/transcodeworks/frasil/commit/a4d54b92f5af5d12b3672fbec1f5d984a1a24642))
* **snapshots:** a newcomer from now on reads its documents after every restart ([#119](https://github.com/transcodeworks/frasil/issues/119)) ([1e37e33](https://github.com/transcodeworks/frasil/commit/1e37e332221e5d320c57e5c506eef84119645176))
* **spaces:** a granting space reads a team's history before its last checkpoint ([#134](https://github.com/transcodeworks/frasil/issues/134)) ([e05db1d](https://github.com/transcodeworks/frasil/commit/e05db1d45981d359095e1ec69c85c5eb6c45ab78))
* **spaces:** a member added back to a granted team writes again in the granting space ([#141](https://github.com/transcodeworks/frasil/issues/141)) ([c752758](https://github.com/transcodeworks/frasil/commit/c752758be1ee4a3279665745e9ad5581a26c4431))
* **sync:** a checkpoint's record object is announced to members connected directly ([#136](https://github.com/transcodeworks/frasil/issues/136)) ([1edfd37](https://github.com/transcodeworks/frasil/commit/1edfd373af518dd4509f316cf8496f80b8706087))
* **sync:** a device's own skeleton events never go on the space's connection ([#122](https://github.com/transcodeworks/frasil/issues/122)) ([965f4d7](https://github.com/transcodeworks/frasil/commit/965f4d741af8ea544e5ee5a1a509b943d3b9aa6e))
* **sync:** an acknowledgement after the other side's Heads is not judged against them, so a newcomer's sync settles ([#97](https://github.com/transcodeworks/frasil/issues/97)) ([b10bdac](https://github.com/transcodeworks/frasil/commit/b10bdac07fd73f2ba38d85a4f7f482ea81573d11))
* **sync:** presents refused for now go again until the peer takes them ([#128](https://github.com/transcodeworks/frasil/issues/128)) ([e43c978](https://github.com/transcodeworks/frasil/commit/e43c9789058793840ecf7dbf2c58f6fe08020ca4))
* **transport:** a device that detaches itself on its own removal closes at once, and only its remover waits ([#103](https://github.com/transcodeworks/frasil/issues/103)) ([4df8780](https://github.com/transcodeworks/frasil/commit/4df8780888f5546a4420f256e3343516a38e076a))
* **transport:** a member acknowledges a leaving device's removal before detaching it, whatever order its Admit comes in ([#106](https://github.com/transcodeworks/frasil/issues/106)) ([c230599](https://github.com/transcodeworks/frasil/commit/c23059909703de656fbcb7fb585b0631305da39f))
* **transport:** a member hands a removed device its removal before it detaches it, whatever order notices are taken in ([#104](https://github.com/transcodeworks/frasil/issues/104)) ([0698ad6](https://github.com/transcodeworks/frasil/commit/0698ad6ad75b331fdd0cb6dd15db68c0fdb545f2))
* **transport:** a member serving catch-up serves by ID any parent of an event it served on the session ([#87](https://github.com/transcodeworks/frasil/issues/87)) ([96e7002](https://github.com/transcodeworks/frasil/commit/96e7002c74512a8e6f52373d130f3691001cbb0b))
* **transport:** a space forgotten while its attach starts detaches that attach alone, and the connection carries on ([#101](https://github.com/transcodeworks/frasil/issues/101)) ([fc970eb](https://github.com/transcodeworks/frasil/commit/fc970eb4e27ef8e6a49377c07b066e1e98382c57))
* **transport:** an end closing a member connection with done first reads what the other end hands over and answers it ([#94](https://github.com/transcodeworks/frasil/issues/94)) ([cb04419](https://github.com/transcodeworks/frasil/commit/cb04419e5f3472fad86440da8f219abc04376a9c))
* **transport:** an item handed over a member connection just before it closes reaches the other device ([#91](https://github.com/transcodeworks/frasil/issues/91)) ([dd8d294](https://github.com/transcodeworks/frasil/commit/dd8d294386eb4e6742d7cc44fb8bca5dd36f3488))
* **units:** a base stub is released when its unit arrives at a device entitled to history ([#176](https://github.com/transcodeworks/frasil/issues/176)) ([bdcbae4](https://github.com/transcodeworks/frasil/commit/bdcbae407a98d9b03d9e30ec92429f9e9ca9ace1))
* **units:** a base stub stands for a unit, and an event of another kind takes its place ([#150](https://github.com/transcodeworks/frasil/issues/150)) ([6bc5df4](https://github.com/transcodeworks/frasil/commit/6bc5df46cd6c8f1d8f7bf5e76c941f6a08d75dfc))
* **units:** a device's first unit after a checkpoint is not left out as a mixed cut ([#159](https://github.com/transcodeworks/frasil/issues/159)) ([9bb1782](https://github.com/transcodeworks/frasil/commit/9bb1782dfc1fea0d4e85a4ce1f7e12e5454848c7))
* **units:** a document behind its base is mended by a member's fresh state ([#180](https://github.com/transcodeworks/frasil/issues/180)) ([2fe1ca8](https://github.com/transcodeworks/frasil/commit/2fe1ca8f6dfaeb5f1ad1bf9bac184e8188ea76a0))
* **units:** a grant names the granted space's space events, and writing waits while a state is sealed to an earlier grant key ([#153](https://github.com/transcodeworks/frasil/issues/153)) ([c907d45](https://github.com/transcodeworks/frasil/commit/c907d45d9d3e4e09d7b05ef193b1f2daed30e01f))
* **units:** a snapshot from a device that started from one carries the stubs of its base ([#177](https://github.com/transcodeworks/frasil/issues/177)) ([eb0ecda](https://github.com/transcodeworks/frasil/commit/eb0ecda263f07e9186ea182ccfefb8a704d0a5e5))
* **units:** a suggestion made late is written again under the unit that re-submits it ([#211](https://github.com/transcodeworks/frasil/issues/211)) ([d08bf37](https://github.com/transcodeworks/frasil/commit/d08bf3708dec4610c1e611e12d3258d23ba16ae9))
* **units:** a unit a base stub names is checked against it when it arrives ([#190](https://github.com/transcodeworks/frasil/issues/190)) ([305f1bf](https://github.com/transcodeworks/frasil/commit/305f1bf26f55ba7629ac2bd2d49288801bdcf8e7))
* **units:** a unit made late twice is re-submitted once and its content returns ([#189](https://github.com/transcodeworks/frasil/issues/189)) ([772f031](https://github.com/transcodeworks/frasil/commit/772f0318b39f460d751f91e74d0ea382c86e9834))
* **units:** edits over a refused unit are written again once it cannot return ([#210](https://github.com/transcodeworks/frasil/issues/210)) ([129b937](https://github.com/transcodeworks/frasil/commit/129b937934c8c86ab075ced2d255eb55d7b6cf76))


### Specification

* **admission:** a cancel read before the result is sent ends either nearby exchange as one after it ([#182](https://github.com/transcodeworks/frasil/issues/182)) ([f892bed](https://github.com/transcodeworks/frasil/commit/f892bed0c00a33ec17bbc7ed5ddd5d1f81cba1de))
* **transport:** a browser's connections carry its origin's cookies, and a gateway before a peer removes them ([#110](https://github.com/transcodeworks/frasil/issues/110)) ([497b44c](https://github.com/transcodeworks/frasil/commit/497b44c2bcc5a5cab61d579fdfc3eedaa59ba158))


### Performance

* **checkpoints:** forgetting finds the checkpoint's past in one walk ([#213](https://github.com/transcodeworks/frasil/issues/213)) ([6a12489](https://github.com/transcodeworks/frasil/commit/6a12489da7f9a1870795d9bc75c1b404fc22cea5))
* **space:** the write rule finds each removal's past once, not once for each unit it weighs ([#118](https://github.com/transcodeworks/frasil/issues/118)) ([821dd83](https://github.com/transcodeworks/frasil/commit/821dd836dc230f1d1786f29983cd9e4443e2d7c4))
* **units:** late units are found in one walk of the log ([#212](https://github.com/transcodeworks/frasil/issues/212)) ([ea423f7](https://github.com/transcodeworks/frasil/commit/ea423f7befc8a827904d13dd23a938f7665f2aba))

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
