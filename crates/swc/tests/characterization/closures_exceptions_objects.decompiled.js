var outer;
(function(_mercury_g, _mercury_apply, _mercury_define) {
    var _mercury_empty = {};
    function _mercury_increment(_mercury_value) {
        return ++_mercury_value;
    }
    function _mercury_decrement(_mercury_value) {
        return --_mercury_value;
    }
    function _mercury_to_numeric(_mercury_value) {
        return _mercury_value++;
    }
    var _mercury_make = [];
    _mercury_make[1] = function(_mercury_env) {
        return function outer(_mercury_a1) {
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
            var _mercury_r12;
            var _mercury_r13;
            var _mercury_r14;
            var _mercury_r15;
            var _mercury_desc;
            var _mercury_thrown;
            var _mercury_pc = 0;
            while(true){
                try {
                    switch(_mercury_pc){
                        case 0:
                            _mercury_r0 = [
                                _mercury_env,
                                void 0
                            ];
                            _mercury_r1 = void 0;
                            _mercury_r2 = void 0;
                            _mercury_r3 = _mercury_empty;
                            _mercury_r0[1] = _mercury_r3;
                            _mercury_r1 = arguments[0];
                            _mercury_r3 = _mercury_make[2](_mercury_r0);
                            _mercury_r2 = _mercury_r3;
                            _mercury_r3 = _mercury_r1;
                            _mercury_r0[1] = _mercury_r3;
                            _mercury_pc = 30;
                            continue;
                        case 30:
                            _mercury_r3 = [
                                _mercury_r0
                            ];
                            _mercury_r4 = _mercury_empty;
                            _mercury_r4 = 0;
                            _mercury_pc = 41;
                            continue;
                        case 41:
                            _mercury_r5 = _mercury_r4;
                            if (_mercury_r5 === _mercury_empty) throw new _mercury_g["ReferenceError"]("accessing an uninitialized variable");
                            _mercury_r5 = _mercury_r5;
                            _mercury_r6 = 3;
                            _mercury_r5 = _mercury_r5 < _mercury_r6;
                            if (!_mercury_r5) _mercury_pc = 125;
                            else _mercury_pc = 57;
                            continue;
                        case 57:
                            _mercury_r5 = _mercury_r2;
                            _mercury_r6 = void 0;
                            _mercury_r7 = _mercury_r4;
                            if (_mercury_r7 === _mercury_empty) throw new _mercury_g["ReferenceError"]("accessing an uninitialized variable");
                            _mercury_r7 = _mercury_r7;
                            _mercury_r5 = _mercury_apply(_mercury_r5, _mercury_r6, [
                                _mercury_r7
                            ]);
                            _mercury_r6 = _mercury_r0[1];
                            if (_mercury_r6 === _mercury_empty) throw new _mercury_g["ReferenceError"]("accessing an uninitialized variable");
                            _mercury_r6 = _mercury_r6;
                            _mercury_r0[1] = _mercury_r5;
                            _mercury_r5 = [
                                _mercury_r0,
                                void 0
                            ];
                            _mercury_r6 = _mercury_r3[1];
                            _mercury_r5[1] = _mercury_r6;
                            _mercury_r3 = _mercury_r5;
                            _mercury_r5 = _mercury_r4;
                            if (_mercury_r5 === _mercury_empty) throw new _mercury_g["ReferenceError"]("accessing an uninitialized variable");
                            _mercury_r5 = _mercury_r5;
                            _mercury_r5 = _mercury_to_numeric(_mercury_r5);
                            _mercury_r6 = _mercury_increment(_mercury_r5);
                            _mercury_r7 = _mercury_r4;
                            if (_mercury_r7 === _mercury_empty) throw new _mercury_g["ReferenceError"]("accessing an uninitialized variable");
                            _mercury_r7 = _mercury_r7;
                            _mercury_r4 = _mercury_r6;
                            _mercury_pc = 41;
                            continue;
                        case 125:
                            _mercury_pc = 160;
                            continue;
                        case 127:
                            _mercury_r3 = _mercury_thrown;
                            _mercury_r4 = [
                                _mercury_r0
                            ];
                            _mercury_r5 = _mercury_empty;
                            _mercury_r5 = _mercury_r3;
                            _mercury_r6 = 1;
                            _mercury_r6 = -_mercury_r6;
                            _mercury_r7 = _mercury_r0[1];
                            if (_mercury_r7 === _mercury_empty) throw new _mercury_g["ReferenceError"]("accessing an uninitialized variable");
                            _mercury_r7 = _mercury_r7;
                            _mercury_r0[1] = _mercury_r6;
                            _mercury_pc = 160;
                            continue;
                        case 160:
                            _mercury_r3 = {};
                            _mercury_r4 = "total";
                            _mercury_r5 = _mercury_r0[1];
                            if (_mercury_r5 === _mercury_empty) throw new _mercury_g["ReferenceError"]("accessing an uninitialized variable");
                            _mercury_r5 = _mercury_r5;
                            _mercury_desc = {};
                            _mercury_desc["value"] = _mercury_r5;
                            _mercury_desc["writable"] = true;
                            _mercury_desc["enumerable"] = true;
                            _mercury_desc["configurable"] = true;
                            _mercury_define(_mercury_r3, _mercury_r4, _mercury_desc);
                            _mercury_r4 = "values";
                            _mercury_r5 = [
                                ,
                                , 
                            ];
                            _mercury_r6 = _mercury_r0[1];
                            if (_mercury_r6 === _mercury_empty) throw new _mercury_g["ReferenceError"]("accessing an uninitialized variable");
                            _mercury_r6 = _mercury_r6;
                            _mercury_desc = {};
                            _mercury_desc["value"] = _mercury_r6;
                            _mercury_desc["writable"] = true;
                            _mercury_desc["enumerable"] = true;
                            _mercury_desc["configurable"] = true;
                            _mercury_define(_mercury_r5, 0, _mercury_desc);
                            _mercury_r6 = 2;
                            _mercury_desc = {};
                            _mercury_desc["value"] = _mercury_r6;
                            _mercury_desc["writable"] = true;
                            _mercury_desc["enumerable"] = true;
                            _mercury_desc["configurable"] = true;
                            _mercury_define(_mercury_r5, 1, _mercury_desc);
                            _mercury_desc = {};
                            _mercury_desc["value"] = _mercury_r5;
                            _mercury_desc["writable"] = true;
                            _mercury_desc["enumerable"] = true;
                            _mercury_desc["configurable"] = true;
                            _mercury_define(_mercury_r3, _mercury_r4, _mercury_desc);
                            return _mercury_r3;
                    }
                } catch (_mercury_caught) {
                    if (30 <= _mercury_pc && _mercury_pc < 125) {
                        _mercury_thrown = _mercury_caught;
                        _mercury_pc = 127;
                        continue;
                    }
                    throw _mercury_caught;
                }
            }
        };
    };
    _mercury_make[2] = function(_mercury_env) {
        return function add(_mercury_a1) {
            var _mercury_r0;
            var _mercury_r1;
            var _mercury_r2;
            var _mercury_r3;
            var _mercury_r4;
            var _mercury_pc = 0;
            while(true){
                switch(_mercury_pc){
                    case 0:
                        _mercury_r0 = [
                            _mercury_env
                        ];
                        _mercury_r1 = void 0;
                        _mercury_r2 = _mercury_env;
                        _mercury_r1 = arguments[0];
                        _mercury_r3 = _mercury_r2[1];
                        if (_mercury_r3 === _mercury_empty) throw new _mercury_g["ReferenceError"]("accessing an uninitialized variable");
                        _mercury_r3 = _mercury_r3;
                        _mercury_r3 = _mercury_r3 + _mercury_r1;
                        _mercury_r4 = _mercury_r2[1];
                        if (_mercury_r4 === _mercury_empty) throw new _mercury_g["ReferenceError"]("accessing an uninitialized variable");
                        _mercury_r4 = _mercury_r4;
                        _mercury_r2[1] = _mercury_r3;
                        _mercury_r3 = _mercury_r2[1];
                        if (_mercury_r3 === _mercury_empty) throw new _mercury_g["ReferenceError"]("accessing an uninitialized variable");
                        _mercury_r3 = _mercury_r3;
                        return _mercury_r3;
                }
            }
        };
    };
    return _mercury_apply(function global() {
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
        var _mercury_r12;
        var _mercury_r13;
        var _mercury_pc = 0;
        while(true){
            switch(_mercury_pc){
                case 0:
                    _mercury_r0 = [
                        void 0
                    ];
                    _mercury_r1 = _mercury_make[1](_mercury_r0);
                    _mercury_r2 = _mercury_g;
                    _mercury_r2["outer"] = _mercury_r1;
                    _mercury_r1 = _mercury_g;
                    if (!("print" in _mercury_r1)) throw new _mercury_g["ReferenceError"]("print" + " is not defined");
                    _mercury_r1 = _mercury_r1["print"];
                    _mercury_r2 = void 0;
                    _mercury_r3 = _mercury_g;
                    if (!("outer" in _mercury_r3)) throw new _mercury_g["ReferenceError"]("outer" + " is not defined");
                    _mercury_r3 = _mercury_r3["outer"];
                    _mercury_r4 = void 0;
                    _mercury_r5 = 1;
                    _mercury_r3 = _mercury_r3(_mercury_r5);
                    _mercury_r1 = _mercury_r1(_mercury_r3);
                    _mercury_r1 = void 0;
                    return _mercury_r1;
            }
        }
    }, _mercury_g, []);
})(this, this["Reflect"]["apply"], this["Reflect"]["defineProperty"]);
