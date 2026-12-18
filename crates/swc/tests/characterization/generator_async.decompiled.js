(function(_mercury_g, _mercury_apply, _mercury_define, _mercury_error, _mercury_promise, _mercury_symbol, _mercury_weak_map, _mercury_slice, _mercury_object, _mercury_object_create, _mercury_object_prototype, _mercury_weak_set, _mercury_reflect_construct, _mercury_type_error) {
    var _mercury_unreachable = new _mercury_error("Unreachable instruction encountered");
    var _mercury_recovered_functions = new _mercury_weak_set();
    var _mercury_new_target_stack = null;
    var _mercury_external_constructor = {};
    function _mercury_mark_function(_mercury_function) {
        _mercury_recovered_functions["add"](_mercury_function);
        return _mercury_function;
    }
    function _mercury_enter_function() {
        var _mercury_entry = _mercury_new_target_stack;
        if (_mercury_entry !== null && _mercury_entry["pending"]) {
            _mercury_entry["pending"] = false;
            return _mercury_entry["target"];
        }
        return void 0;
    }
    function _mercury_call_with_new_target(_mercury_function, _mercury_new_target, _mercury_this_value, _mercury_arguments_value) {
        if (_mercury_new_target === void 0) return _mercury_apply(_mercury_function, _mercury_this_value, _mercury_arguments_value);
        if (_mercury_recovered_functions["has"](_mercury_function)) {
            var _mercury_entry = {
                target: _mercury_new_target,
                pending: true,
                next: _mercury_new_target_stack
            };
            _mercury_new_target_stack = _mercury_entry;
            try {
                return _mercury_apply(_mercury_function, _mercury_this_value, _mercury_arguments_value);
            } finally{
                _mercury_new_target_stack = _mercury_entry["next"];
            }
        }
        return _mercury_reflect_construct(_mercury_function, _mercury_arguments_value, _mercury_new_target);
    }
    function _mercury_construct_value(_mercury_function, _mercury_this_value, _mercury_arguments_value, _mercury_external_construct) {
        if (_mercury_recovered_functions["has"](_mercury_function)) {
            var _mercury_entry = {
                target: _mercury_function,
                pending: true,
                next: _mercury_new_target_stack
            };
            _mercury_new_target_stack = _mercury_entry;
            try {
                return _mercury_apply(_mercury_function, _mercury_this_value, _mercury_arguments_value);
            } finally{
                _mercury_new_target_stack = _mercury_entry["next"];
            }
        }
        return _mercury_external_construct();
    }
    function _mercury_construct_spread(_mercury_function, _mercury_arguments_value) {
        if (_mercury_recovered_functions["has"](_mercury_function)) {
            var _mercury_this_value = _mercury_create_this(_mercury_function["prototype"]);
            return _mercury_select_object(_mercury_this_value, _mercury_construct_value(_mercury_function, _mercury_this_value, _mercury_arguments_value, function() {
                return _mercury_reflect_construct(_mercury_function, _mercury_arguments_value);
            }));
        }
        return _mercury_reflect_construct(_mercury_function, _mercury_arguments_value);
    }
    function _mercury_constructor_prototype(_mercury_function) {
        if (_mercury_recovered_functions["has"](_mercury_function)) {
            return _mercury_function["prototype"];
        }
        return _mercury_external_constructor;
    }
    function _mercury_create_this_for_new(_mercury_function) {
        if (_mercury_recovered_functions["has"](_mercury_function)) {
            return _mercury_create_this(_mercury_function["prototype"]);
        }
        return _mercury_external_constructor;
    }
    function _mercury_create_this(_mercury_prototype) {
        if (_mercury_prototype === _mercury_external_constructor) return _mercury_prototype;
        if (_mercury_prototype === null || typeof _mercury_prototype === "object" || typeof _mercury_prototype === "function") {
            return _mercury_object_create(_mercury_prototype);
        }
        return _mercury_object_create(_mercury_object_prototype);
    }
    function _mercury_select_object(_mercury_this_value, _mercury_return_value) {
        if (_mercury_return_value !== null && (typeof _mercury_return_value === "object" || typeof _mercury_return_value === "function")) {
            return _mercury_return_value;
        }
        return _mercury_this_value;
    }
    function _mercury_construct_result(_mercury_new_target, _mercury_this_value, _mercury_return_value) {
        return _mercury_new_target === void 0 ? _mercury_return_value : _mercury_select_object(_mercury_this_value, _mercury_return_value);
    }
    var _mercury_generator_states = new _mercury_weak_map();
    var _mercury_generator_create = _mercury_object["create"];
    var _mercury_generator_get_prototype_of = _mercury_object["getPrototypeOf"];
    var _mercury_generator_function_prototype = _mercury_generator_create(_mercury_generator_get_prototype_of(_mercury_apply));
    var _mercury_generator_prototype = _mercury_generator_create(_mercury_generator_get_prototype_of(_mercury_generator_get_prototype_of([][_mercury_symbol["iterator"]]())));
    _mercury_define(_mercury_generator_function_prototype, "prototype", {
        value: _mercury_generator_prototype,
        configurable: true
    });
    _mercury_define(_mercury_generator_function_prototype, _mercury_symbol["toStringTag"], {
        value: "GeneratorFunction",
        configurable: true
    });
    _mercury_define(_mercury_generator_prototype, "constructor", {
        value: _mercury_generator_function_prototype,
        configurable: true
    });
    _mercury_define(_mercury_generator_prototype, _mercury_symbol["toStringTag"], {
        value: "Generator",
        configurable: true
    });
    function _mercury_generator_method(_mercury_action_value) {
        return function(_mercury_value) {
            var _mercury_resume = _mercury_generator_states["get"](this);
            if (_mercury_resume === void 0) {
                throw new _mercury_type_error("Generator method called on an incompatible receiver");
            }
            return _mercury_resume(_mercury_action_value, _mercury_value);
        };
    }
    _mercury_define(_mercury_generator_prototype, "next", {
        value: _mercury_generator_method("next"),
        writable: true,
        configurable: true
    });
    _mercury_define(_mercury_generator_prototype, "return", {
        value: _mercury_generator_method("return"),
        writable: true,
        configurable: true
    });
    _mercury_define(_mercury_generator_prototype, "throw", {
        value: _mercury_generator_method("throw"),
        writable: true,
        configurable: true
    });
    function _mercury_generator_function(_mercury_function) {
        _mercury_object["setPrototypeOf"](_mercury_function, _mercury_generator_function_prototype);
        _mercury_define(_mercury_function, "prototype", {
            value: _mercury_generator_create(_mercury_generator_prototype),
            writable: true,
            enumerable: false,
            configurable: false
        });
        return _mercury_function;
    }
    function _mercury_generator(_mercury_init, _mercury_this_value, _mercury_arguments_value, _mercury_callee, _mercury_numeric_actions) {
        var _mercury_prototype = _mercury_callee === void 0 ? _mercury_generator_prototype : _mercury_callee["prototype"];
        if (_mercury_prototype === null || (typeof _mercury_prototype !== "object" && typeof _mercury_prototype !== "function")) {
            _mercury_prototype = _mercury_generator_prototype;
        }
        var _mercury_step = _mercury_apply(_mercury_init, _mercury_this_value, _mercury_arguments_value);
        var _mercury_done = false;
        var _mercury_started = false;
        var _mercury_running = false;
        var _mercury_iterator = _mercury_generator_create(_mercury_prototype);
        function _mercury_resume_generator(_mercury_action_value, _mercury_sent_value) {
            if (_mercury_running) throw new _mercury_type_error("Generator is already running");
            if (_mercury_done) {
                if (_mercury_action_value === "throw") throw _mercury_sent_value;
                return {
                    value: _mercury_action_value === "return" ? _mercury_sent_value : void 0,
                    done: true
                };
            }
            if (!_mercury_started) {
                _mercury_started = true;
                if (_mercury_action_value === "next") _mercury_sent_value = void 0;
            }
            _mercury_running = true;
            try {
                var _mercury_bytecode_action = !_mercury_numeric_actions ? _mercury_action_value : _mercury_action_value === "throw" ? 1 : _mercury_action_value === "return" ? 2 : 0;
                var _mercury_result = _mercury_step(_mercury_bytecode_action, _mercury_sent_value);
                _mercury_done = _mercury_result["done"];
                return _mercury_result;
            } catch (_mercury_error) {
                _mercury_done = true;
                throw _mercury_error;
            } finally{
                _mercury_running = false;
            }
        }
        _mercury_generator_states["set"](_mercury_iterator, _mercury_resume_generator);
        return _mercury_iterator;
    }
    function _mercury_spawn_async(_mercury_generator_function, _mercury_this_value, _mercury_arguments_value) {
        return new _mercury_promise(function(_mercury_resolve, _mercury_reject) {
            var _mercury_iterator = _mercury_apply(_mercury_generator_function, _mercury_this_value, _mercury_arguments_value);
            function _mercury_advance(_mercury_action_value, _mercury_sent_value) {
                var _mercury_result;
                try {
                    _mercury_result = _mercury_iterator[_mercury_action_value](_mercury_sent_value);
                } catch (_mercury_error) {
                    _mercury_reject(_mercury_error);
                    return;
                }
                if (_mercury_result["done"]) {
                    _mercury_resolve(_mercury_result["value"]);
                    return;
                }
                _mercury_promise["resolve"](_mercury_result["value"])["then"](function(_mercury_value) {
                    _mercury_advance("next", _mercury_value);
                }, function(_mercury_error) {
                    _mercury_advance("throw", _mercury_error);
                });
            }
            _mercury_advance("next", void 0);
        });
    }
    function _mercury_ensure_object(_mercury_value, _mercury_message) {
        if (_mercury_value === null || (typeof _mercury_value !== "object" && typeof _mercury_value !== "function")) {
            throw new _mercury_type_error(_mercury_message);
        }
        return _mercury_value;
    }
    function _mercury_get_method(_mercury_value, _mercury_key) {
        var _mercury_method = _mercury_value[_mercury_key];
        if (_mercury_method === null || _mercury_method === void 0) return void 0;
        if (typeof _mercury_method !== "function") throw new _mercury_type_error(_mercury_key + " is not callable");
        return _mercury_method;
    }
    function _mercury_throw_type_error(_mercury_message) {
        throw new _mercury_type_error(_mercury_message);
    }
    function _mercury_throw_reference_error(_mercury_message) {
        throw new _mercury_reference_error(_mercury_message);
    }
    var _mercury_make = [];
    _mercury_make[1] = function(_mercury_env) {
        var _mercury_callee = _mercury_generator_function(_mercury_mark_function(function generatorBody() {
            var _mercury_function_new_target = new.target || _mercury_enter_function();
            if (_mercury_function_new_target !== void 0) throw new _mercury_type_error("invalid function invocation");
            var _mercury_this = this;
            var _mercury_args = arguments;
            var _mercury_r0;
            var _mercury_r1;
            var _mercury_r2;
            var _mercury_r3;
            var _mercury_r4;
            var _mercury_r5;
            var _mercury_pc = 0;
            var _mercury_suspended = false;
            var _mercury_delegated = false;
            return function(_mercury_action, _mercury_resume) {
                while(true){
                    switch(_mercury_pc){
                        case 0:
                            if (_mercury_action === "throw") throw _mercury_resume;
                            _mercury_r0 = _mercury_resume;
                            _mercury_r1 = _mercury_action === "return";
                            _mercury_r2 = void 0;
                            _mercury_pc = 6;
                            _mercury_suspended = true;
                            if (_mercury_suspended) {
                                _mercury_suspended = false;
                                if (_mercury_delegated) {
                                    _mercury_delegated = false;
                                    return _mercury_r2;
                                }
                                return {
                                    ["value"]: _mercury_r2,
                                    ["done"]: false
                                };
                            } else return {
                                ["value"]: _mercury_r2,
                                ["done"]: true
                            };
                        case 10:
                            throw _mercury_unreachable;
                    }
                }
            };
        }));
        return _mercury_callee;
    };
    _mercury_make[2] = function(_mercury_env) {
        return _mercury_mark_function(function asyncAdapter() {
            var _mercury_function_new_target = new.target || _mercury_enter_function();
            if (_mercury_function_new_target !== void 0) throw new _mercury_type_error("invalid function invocation");
            var _mercury_param_args = _mercury_apply(_mercury_slice, arguments, []);
            var _mercury_r0;
            var _mercury_r1;
            var _mercury_r2;
            var _mercury_r3;
            var _mercury_r4;
            var _mercury_r5;
            var _mercury_r6;
            var _mercury_r7;
            var _mercury_r8;
            var _mercury_r9;
            var _mercury_r10;
            var _mercury_r11;
            var _mercury_pc = 0;
            while(true){
                switch(_mercury_pc){
                    case 0:
                        _mercury_r2 = arguments;
                        _mercury_r1 = void 0;
                        _mercury_r0 = _mercury_make[1](_mercury_r1);
                        _mercury_r3 = _mercury_spawn_async;
                        _mercury_r0 = _mercury_r3(_mercury_r0, _mercury_r1, _mercury_r2);
                        return _mercury_r0;
                }
            }
        });
    };
    return _mercury_apply(_mercury_mark_function(function global() {
        var _mercury_function_new_target = new.target || _mercury_enter_function();
        var _mercury_r0;
        var _mercury_r1;
        var _mercury_r2;
        var _mercury_r3;
        var _mercury_pc = 0;
        while(true){
            switch(_mercury_pc){
                case 0:
                    _mercury_r1 = void 0;
                    _mercury_r0 = _mercury_make[2](_mercury_r1);
                    return _mercury_r0;
            }
        }
    }), _mercury_g, []);
})(this, this["Reflect"]["apply"], this["Reflect"]["defineProperty"], this["Error"], this["Promise"], this["Symbol"], this["WeakMap"], this["Array"]["prototype"]["slice"], this["Object"], this["Object"]["create"], this["Object"]["prototype"], this["WeakSet"], this["Reflect"]["construct"], this["TypeError"]);
