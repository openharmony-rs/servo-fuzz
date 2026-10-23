// A small WebIDL file covering what the model extracts.

[Global=Window, Exposed=Window]
interface Window : EventTarget {
  attribute EventHandler onfoo;
  attribute OnErrorEventHandler onerror;
  [PutForwards=href] readonly attribute Thing thing;
};

[Global=Worker, Exposed=Worker]
interface WorkerGlobalScope {};

[Exposed=(Window,Worker)]
interface EventTarget {
  constructor();
  undefined addEventListener(DOMString type, EventListener? callback);
};

[Exposed=Window]
interface Event {
  constructor(DOMString type, optional EventInit eventInitDict = {});
  readonly attribute DOMString type;
};

dictionary EventInit {
  boolean bubbles = false;
};

[LegacyTreatNonObjectAsNull]
callback EventHandlerNonNull = any (Event event);
typedef EventHandlerNonNull? EventHandler;
[LegacyTreatNonObjectAsNull]
callback OnErrorEventHandlerNonNull = any ((Event or DOMString) event, optional DOMString source);
typedef OnErrorEventHandlerNonNull? OnErrorEventHandler;

[Exposed=Window]
callback interface EventListener {
  undefined handleEvent(Event event);
};

typedef (ArrayBufferView or ArrayBuffer) BufferSource;

callback ThingCallback = boolean (Thing thing, unsigned long index);

enum ThingMode { "fast", "slow" };

dictionary ThingInit : EventInit {
  required ThingMode mode;
  sequence<long> sizes;
  record<DOMString, double> weights;
};

[Exposed=(Window,Worker), LegacyFactoryFunction=Gadget(optional unsigned long width)]
interface Thing : EventTarget {
  [HTMLConstructor] constructor();
  const unsigned short BIG = 2;
  attribute DOMString href;
  attribute EventHandler onbar;
  [Pref="dom_thing_extra"] readonly attribute (Thing or ByteString)? extra;
  stringifier;
  Promise<Thing> load(ThingInit init, ThingCallback callback, [EnforceRange] unsigned long count, long... more);
  static Thing create(optional USVString name = "");
  static readonly attribute boolean ready;
  getter Thing? item(unsigned long index);
  readonly attribute unsigned long length;
  getter DOMString (DOMString name);
  setter undefined (DOMString name, DOMString value);
  undefined overloaded(long a);
  undefined overloaded(DOMString a, Float32Array b);
  [Exposed=Worker] undefined workerOnly();
};

[Exposed=Window, Pref="dom_things_enabled"]
interface ThingSet {
  setlike<Thing>;
};

[Exposed=Window]
interface ThingMap {
  readonly maplike<DOMString, Thing>;
};

[Exposed=Window]
interface ThingList {
  iterable<Thing>;
  getter Thing (unsigned long index);
  readonly attribute unsigned long length;
};

[Exposed=Window]
namespace Things {
  Thing make(BufferSource data);
  readonly attribute long count;
};

[Exposed=Worker]
interface WorkerThing {};

// AbstractParent has no creator of its own; it is creatable only as Concrete's ancestor. Widget has
// no creator but AbstractParent.makeWidget() returns it, so Widget is creatable only if the ancestor
// step runs inside the creatability fixpoint (so the ancestor's returns are followed afterwards).
[Exposed=Window]
interface AbstractParent {
  Widget makeWidget();
};

[Exposed=Window]
interface Concrete : AbstractParent {
  constructor();
};

[Exposed=Window]
interface Widget {};
