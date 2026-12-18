//! Embedded JavaScript runtime support used by decompiled output.
//!
//! These helpers are not opcode lowering. They are small, source-authored runtime
//! fragments parsed once into SWC syntax trees and selectively prepended to
//! recovered programs when the bytecode requires their semantics.

use swc_core::{
    common::{FileName, SourceMap, sync::Lrc},
    ecma::{
        ast::{EsVersion, Stmt},
        parser::{Parser, StringInput, Syntax, lexer::Lexer},
    },
};

pub(crate) fn numeric_runtime() -> Vec<Stmt> {
    const SOURCE: &str = r#"
function _increment(_value) {
    return ++_value;
}
function _decrement(_value) {
    return --_value;
}
function _to_numeric(_value) {
    return _value++;
}
"#;
    embedded_runtime("mercury-numeric-runtime.js", SOURCE)
}

pub(crate) fn typed_runtime() -> Vec<Stmt> {
    const SOURCE: &str = r#"
function _add32(left, right) { return (left + right) | 0; }
function _sub32(left, right) { return (left - right) | 0; }
function _mul32(left, right) { return _imul(left, right); }
function _divi32(left, right) { return ((left | 0) / (right | 0)) | 0; }
function _divu32(left, right) {
    return (((left | 0) >>> 0) / ((right | 0) >>> 0)) | 0;
}
function _memory_view(memory) {
    return new _data_view(memory.buffer, memory.byteOffset, memory.byteLength);
}
function _memory_address(address, width) {
    address = (address | 0) >>> 0;
    return address - address % width;
}
function _load_i8(memory, address) {
    return _memory_view(memory).getInt8(_memory_address(address, 1));
}
function _load_u8(memory, address) {
    return _memory_view(memory).getUint8(_memory_address(address, 1));
}
function _load_i16(memory, address) {
    return _memory_view(memory).getInt16(_memory_address(address, 2), true);
}
function _load_u16(memory, address) {
    return _memory_view(memory).getUint16(_memory_address(address, 2), true);
}
function _load_i32(memory, address) {
    return _memory_view(memory).getInt32(_memory_address(address, 4), true);
}
function _load_u32(memory, address) {
    return _memory_view(memory).getUint32(_memory_address(address, 4), true) | 0;
}
function _store8(memory, address, value) {
    _memory_view(memory).setInt8(_memory_address(address, 1), value);
}
function _store16(memory, address, value) {
    _memory_view(memory).setInt16(_memory_address(address, 2), value, true);
}
function _store32(memory, address, value) {
    _memory_view(memory).setInt32(_memory_address(address, 4), value, true);
}
"#;
    embedded_runtime("mercury-typed-runtime.js", SOURCE)
}

pub(crate) fn restricted_global_runtime() -> Vec<Stmt> {
    const SOURCE: &str = r#"
function _throw_if_restricted_global(_name) {
    var _descriptor = _apply(_get_own_descriptor, _object, [_g, _name]);
    if (_descriptor !== void 0 && !_descriptor["configurable"]) {
        throw new _syntax_error("Name is a restricted global identifier");
    }
}
"#;
    embedded_runtime("mercury-restricted-global-runtime.js", SOURCE)
}
pub(crate) fn coerce_this_runtime() -> Vec<Stmt> {
    const SOURCE: &str = r#"
function _coerce_this(_value) {
    if (_value === null || _value === void 0) {
        return _g;
    }
    return _object(_value);
}
"#;
    embedded_runtime("mercury-coerce-this-runtime.js", SOURCE)
}
pub(crate) fn direct_eval_runtime() -> Vec<Stmt> {
    const SOURCE: &str = r#"
function _direct_eval(_source, _strict_caller) {
    if (_strict_caller && typeof _source === "string") {
        _source = "\"use strict\";\n" + _source;
    }
    return _eval(_source);
}
"#;
    embedded_runtime("mercury-direct-eval-runtime.js", SOURCE)
}
pub(crate) fn property_enumeration_runtime() -> Vec<Stmt> {
    const SOURCE: &str = r#"
function _for_in_begin(_value) {
    if (_value === null || _value === void 0) {
        return [void 0, _value];
    }
    var _boxed = _object(_value);
    var _names = [];
    for (var _name in _boxed) {
        // Defined, not assigned, so setters on Object.prototype don't see it.
        _define(_names, _names["length"], {
            value: _name,
            writable: true,
            enumerable: true,
            configurable: true
        });
    }
    return [_names, _boxed];
}
function _for_in_next(_names, _object_value, _index, _size) {
    while (_index < _size) {
        var _name = _names[_index++];
        if (_name in _object_value) {
            return [_name, _index];
        }
    }
    return [void 0, _index];
}
"#;
    embedded_runtime("mercury-property-enumeration-runtime.js", SOURCE)
}
pub(crate) fn iterator_runtime() -> Vec<Stmt> {
    const SOURCE: &str = r#"
function _is_object(_value) {
    return _value !== null && (typeof _value === "object" || typeof _value === "function");
}
function _iterator_begin(_source) {
    var _method = _source[_symbol["iterator"]];
    var _iterator_value = _apply(_method, _source, []);
    if (!_is_object(_iterator_value)) {
        throw new _type_error("iterator method did not return an object");
    }
    return [_iterator_value, _iterator_value["next"]];
}
function _iterator_next(_iterator_value, _next) {
    var _result = _apply(_next, _iterator_value, []);
    if (!_is_object(_result)) {
        throw new _type_error("iterator.next() did not return an object");
    }
    if (_result["done"]) {
        return [void 0, void 0];
    }
    return [_result["value"], _iterator_value];
}
function _iterator_close(_iterator_value, _ignore_inner_exception) {
    if (!_is_object(_iterator_value)) {
        return;
    }
    try {
        var _close = _iterator_value["return"];
        if (_close === null || _close === void 0) {
            return;
        }
        var _result = _apply(_close, _iterator_value, []);
        if (!_is_object(_result)) {
            throw new _type_error("iterator.return() did not return an object");
        }
    } catch (_error) {
        if (!_ignore_inner_exception) {
            throw _error;
        }
    }
}
"#;
    embedded_runtime("mercury-iterator-runtime.js", SOURCE)
}
pub(crate) fn copy_data_properties_runtime() -> Vec<Stmt> {
    const SOURCE: &str = r#"
function _copy_data_properties(_target, _source, _excluded) {
    if (_target === null || (typeof _target !== "object" && typeof _target !== "function")) {
        return void 0;
    }
    if (_source === null || _source === void 0) {
        return _target;
    }
    var _from = _object(_source);
    var _keys = _apply(_own_keys, void 0, [_from]);
    for (var _index = 0; _index < _keys["length"]; _index++) {
        var _key = _keys[_index];
        // Excluded keys are skipped before their descriptors are read.
        if (_excluded !== void 0 && _apply(_has_own, _excluded, [_key])) {
            continue;
        }
        var _descriptor = _apply(_get_own_descriptor, _object, [_from, _key]);
        if (_descriptor !== void 0 && _descriptor["enumerable"]) {
            var _value = _from[_key];
            if (!_define(_target, _key, {
                value: _value,
                writable: true,
                enumerable: true,
                configurable: true
            })) {
                throw new _type_error("cannot define copied property");
            }
        }
    }
    return _target;
}
"#;
    embedded_runtime("mercury-copy-data-properties-runtime.js", SOURCE)
}
pub(crate) fn prototype_runtime() -> Vec<Stmt> {
    const SOURCE: &str = r#"
function _silent_set_prototype_of(_target, _parent) {
    if (_parent === null || typeof _parent === "object" || typeof _parent === "function") {
        _apply(_set_prototype_of, _object, [_target, _parent]);
    }
    return _target;
}
"#;
    embedded_runtime("mercury-prototype-runtime.js", SOURCE)
}
pub(crate) fn property_key_runtime() -> Vec<Stmt> {
    // A computed key in an object literal performs exactly ToPropertyKey and,
    // unlike an assignment, never reaches the `__proto__` setter.
    const SOURCE: &str = r#"
function _to_property_key(_value) {
    return _own_keys({ [_value]: 0 })[0];
}
"#;
    embedded_runtime("mercury-property-key-runtime.js", SOURCE)
}
pub(crate) fn closure_env_runtime() -> Vec<Stmt> {
    const SOURCE: &str = r#"
function _with_env(_closure, _environment) {
    _closure_envs["set"](_closure, _environment);
    return _closure;
}
function _closure_env(_closure) {
    var _environment = _closure_envs["get"](_closure);
    if (_environment === void 0) {
        throw new _type_error("closure environment was not recorded");
    }
    return _environment;
}
"#;
    embedded_runtime("mercury-closure-env-runtime.js", SOURCE)
}
pub(crate) fn array_spread_runtime() -> Vec<Stmt> {
    const SOURCE: &str = r#"
function _array_spread(_target, _source, _index) {
    for (var _value of _source) {
        if (!_define(_target, _index, {
            value: _value,
            writable: true,
            enumerable: true,
            configurable: true
        })) {
            throw new _type_error("cannot define spread element");
        }
        _index++;
    }
    return _index;
}
"#;
    embedded_runtime("mercury-array-spread-runtime.js", SOURCE)
}
// Hermes's getTemplateObject: a frozen array of cooked strings with a frozen
// `raw` array, created once per template id. Elements are defined rather than
// assigned so setters on Object.prototype don't see them.
pub(crate) fn template_object_runtime() -> Vec<Stmt> {
    const SOURCE: &str = r#"
function _template_object(_id, _dup, _strings) {
    var _cached = _template_objects[_id];
    if (_cached !== void 0) {
        return _cached;
    }
    var _count = _dup ? _strings["length"] : _strings["length"] / 2;
    var _cooked_start = _dup ? 0 : _count;
    var _raw = [];
    var _cooked = [];
    for (var _index = 0; _index < _count; _index++) {
        _define(_raw, _index, {
            value: _strings[_index],
            enumerable: true
        });
        _define(_cooked, _index, {
            value: _strings[_cooked_start + _index],
            enumerable: true
        });
    }
    _define(_cooked, "raw", {
        value: _freeze(_raw)
    });
    return _template_objects[_id] = _freeze(_cooked);
}
"#;
    embedded_runtime("mercury-template-object-runtime.js", SOURCE)
}
pub(crate) fn private_builtin_runtime() -> Vec<Stmt> {
    const SOURCE: &str = r#"
function _ensure_object(_value, _message) {
    if (_value === null || (typeof _value !== "object" && typeof _value !== "function")) {
        throw new _type_error(_message);
    }
    return _value;
}
function _get_method(_value, _key) {
    var _method = _value[_key];
    if (_method === null || _method === void 0) return void 0;
    if (typeof _method !== "function") throw new _type_error(_key + " is not callable");
    return _method;
}
function _throw_type_error(_message) {
    throw new _type_error(_message);
}
function _throw_reference_error(_message) {
    throw new _reference_error(_message);
}
"#;
    embedded_runtime("mercury-private-builtin-runtime.js", SOURCE)
}
pub(crate) fn function_name_runtime() -> Vec<Stmt> {
    const SOURCE: &str = r#"
function _name_function(_function, _name) {
    _define(_function, "name", { value: _name, configurable: true });
    return _function;
}
"#;
    embedded_runtime("mercury-function-name-runtime.js", SOURCE)
}
pub(crate) fn class_runtime() -> Vec<Stmt> {
    const SOURCE: &str = r#"
function _create_class(_constructor, _superclass, _derived) {
    var _prototype_parent = _object_prototype;
    if (_derived) {
        if (_superclass === null) {
            _prototype_parent = null;
        } else {
            _set_prototype_of(_constructor, _superclass);
            _prototype_parent = _superclass["prototype"];
            if (_prototype_parent !== null && typeof _prototype_parent !== "object" &&
                typeof _prototype_parent !== "function") {
                throw new _type_error("Base class prototype is neither null nor an object");
            }
        }
    }
    var _home = _object_create(_prototype_parent);
    _define(_constructor, "prototype", {
        value: _home,
        writable: false,
        enumerable: false,
        configurable: false
    });
    _define(_home, "constructor", {
        value: _constructor,
        writable: true,
        enumerable: false,
        configurable: true
    });
    return _constructor;
}
"#;
    embedded_runtime("mercury-class-runtime.js", SOURCE)
}
pub(crate) fn shape_runtime() -> Vec<Stmt> {
    const SOURCE: &str = r#"
var _object_shapes = new _shape_map();
function _shaped_object(_value, _keys) {
    _object_shapes["set"](_value, _keys);
    return _value;
}
function _own_slot_key(_value, _slot) {
    return _object_shapes["get"](_value)[_slot];
}
"#;
    embedded_runtime("mercury-shape-runtime.js", SOURCE)
}
pub(crate) fn construction_runtime() -> Vec<Stmt> {
    const SOURCE: &str = r#"
var _recovered_functions = new _weak_set();
// A linked list of object literals rather than an array: array pushes and
// reads go through Object.prototype, where an index accessor that is itself a
// recovered function would re-enter this code.
var _new_target_stack = null;
var _external_constructor = {};
function _mark_function(_function) {
    _recovered_functions["add"](_function);
    return _function;
}
function _enter_function() {
    var _entry = _new_target_stack;
    if (_entry !== null && _entry["pending"]) {
        _entry["pending"] = false;
        return _entry["target"];
    }
    return void 0;
}
function _call_with_new_target(_function, _new_target, _this_value, _arguments_value) {
    if (_new_target === void 0) return _apply(_function, _this_value, _arguments_value);
    if (_recovered_functions["has"](_function)) {
        var _entry = { target: _new_target, pending: true, next: _new_target_stack };
        _new_target_stack = _entry;
        try {
            return _apply(_function, _this_value, _arguments_value);
        } finally {
            _new_target_stack = _entry["next"];
        }
    }
    return _reflect_construct(_function, _arguments_value, _new_target);
}
function _construct_value(_function, _this_value, _arguments_value, _external_construct) {
    if (_recovered_functions["has"](_function)) {
        var _entry = { target: _function, pending: true, next: _new_target_stack };
        _new_target_stack = _entry;
        try {
            return _apply(_function, _this_value, _arguments_value);
        } finally {
            _new_target_stack = _entry["next"];
        }
    }
    return _external_construct();
}
function _construct_spread(_function, _arguments_value) {
    if (_recovered_functions["has"](_function)) {
        var _this_value = _create_this(_function["prototype"]);
        return _select_object(_this_value, _construct_value(
            _function,
            _this_value,
            _arguments_value,
            function () { return _reflect_construct(_function, _arguments_value); }
        ));
    }
    return _reflect_construct(_function, _arguments_value);
}
function _constructor_prototype(_function) {
    if (_recovered_functions["has"](_function)) {
        return _function["prototype"];
    }
    return _external_constructor;
}
function _create_this_for_new(_function) {
    if (_recovered_functions["has"](_function)) {
        return _create_this(_function["prototype"]);
    }
    return _external_constructor;
}
function _create_this(_prototype) {
    if (_prototype === _external_constructor) return _prototype;
    if (_prototype === null || typeof _prototype === "object" || typeof _prototype === "function") {
        return _object_create(_prototype);
    }
    return _object_create(_object_prototype);
}
function _select_object(_this_value, _return_value) {
    if (_return_value !== null &&
        (typeof _return_value === "object" || typeof _return_value === "function")) {
        return _return_value;
    }
    return _this_value;
}
function _construct_result(_new_target, _this_value, _return_value) {
    return _new_target === void 0 ? _return_value : _select_object(_this_value, _return_value);
}
"#;
    embedded_runtime("mercury-construction-runtime.js", SOURCE)
}
pub(crate) fn suspension_runtime() -> Vec<Stmt> {
    const SOURCE: &str = r#"
// Stand-ins for %GeneratorFunction.prototype% and %GeneratorPrototype%, laid
// out as in the spec. Generator objects keep their resume function here.
var _generator_states = new _weak_map();
var _generator_create = _object["create"];
var _generator_get_prototype_of = _object["getPrototypeOf"];
var _generator_function_prototype = _generator_create(_generator_get_prototype_of(_apply));
var _generator_prototype = _generator_create(
    _generator_get_prototype_of(_generator_get_prototype_of([][_symbol["iterator"]]())));
_define(_generator_function_prototype, "prototype", {
    value: _generator_prototype,
    configurable: true
});
_define(_generator_function_prototype, _symbol["toStringTag"], {
    value: "GeneratorFunction",
    configurable: true
});
_define(_generator_prototype, "constructor", {
    value: _generator_function_prototype,
    configurable: true
});
_define(_generator_prototype, _symbol["toStringTag"], {
    value: "Generator",
    configurable: true
});
function _generator_method(_action_value) {
    return function(_value) {
        var _resume = _generator_states["get"](this);
        if (_resume === void 0) {
            throw new _type_error("Generator method called on an incompatible receiver");
        }
        return _resume(_action_value, _value);
    };
}
_define(_generator_prototype, "next", {
    value: _generator_method("next"),
    writable: true,
    configurable: true
});
_define(_generator_prototype, "return", {
    value: _generator_method("return"),
    writable: true,
    configurable: true
});
_define(_generator_prototype, "throw", {
    value: _generator_method("throw"),
    writable: true,
    configurable: true
});
function _generator_function(_function) {
    _object["setPrototypeOf"](_function, _generator_function_prototype);
    _define(_function, "prototype", {
        value: _generator_create(_generator_prototype),
        writable: true,
        enumerable: false,
        configurable: false
    });
    return _function;
}
function _generator(_init, _this_value, _arguments_value, _callee, _numeric_actions) {
    var _prototype = _callee === void 0 ? _generator_prototype : _callee["prototype"];
    if (_prototype === null || (typeof _prototype !== "object" && typeof _prototype !== "function")) {
        _prototype = _generator_prototype;
    }
    var _step = _apply(_init, _this_value, _arguments_value);
    var _done = false;
    var _started = false;
    var _running = false;
    var _iterator = _generator_create(_prototype);
    function _resume_generator(_action_value, _sent_value) {
        if (_running) throw new _type_error("Generator is already running");
        if (_done) {
            if (_action_value === "throw") throw _sent_value;
            return { value: _action_value === "return" ? _sent_value : void 0, done: true };
        }
        if (!_started) {
            _started = true;
            if (_action_value === "next") _sent_value = void 0;
        }
        _running = true;
        try {
            var _bytecode_action = !_numeric_actions ? _action_value :
                _action_value === "throw" ? 1 : _action_value === "return" ? 2 : 0;
            var _result = _step(_bytecode_action, _sent_value);
            _done = _result["done"];
            return _result;
        } catch (_error) {
            _done = true;
            throw _error;
        } finally {
            _running = false;
        }
    }
    _generator_states["set"](_iterator, _resume_generator);
    return _iterator;
}
function _spawn_async(_generator_function, _this_value, _arguments_value) {
    return new _promise(function(_resolve, _reject) {
        var _iterator = _apply(_generator_function, _this_value, _arguments_value);
        function _advance(_action_value, _sent_value) {
            var _result;
            try {
                _result = _iterator[_action_value](_sent_value);
            } catch (_error) {
                _reject(_error);
                return;
            }
            if (_result["done"]) {
                _resolve(_result["value"]);
                return;
            }
            _promise["resolve"](_result["value"])["then"](
                function(_value) { _advance("next", _value); },
                function(_error) { _advance("throw", _error); }
            );
        }
        _advance("next", void 0);
    });
}
function _ensure_object(_value, _message) {
    if (_value === null || (typeof _value !== "object" && typeof _value !== "function")) {
        throw new _type_error(_message);
    }
    return _value;
}
function _get_method(_value, _key) {
    var _method = _value[_key];
    if (_method === null || _method === void 0) return void 0;
    if (typeof _method !== "function") throw new _type_error(_key + " is not callable");
    return _method;
}
function _throw_type_error(_message) {
    throw new _type_error(_message);
}
function _throw_reference_error(_message) {
    throw new _reference_error(_message);
}
"#;
    embedded_runtime("mercury-suspension-runtime.js", SOURCE)
}
fn embedded_runtime(name: &str, source: &'static str) -> Vec<Stmt> {
    let source_map: Lrc<SourceMap> = Default::default();
    let file = source_map.new_source_file(FileName::Custom(name.into()).into(), source);
    let lexer = Lexer::new(
        Syntax::Es(Default::default()),
        EsVersion::latest(),
        StringInput::from(&*file),
        None,
    );
    let mut parser = Parser::new_from(lexer);
    parser
        .parse_script()
        .expect("embedded decompiler runtime must parse")
        .body
}
